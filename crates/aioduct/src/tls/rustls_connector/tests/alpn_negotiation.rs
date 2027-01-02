use super::*;
use crate::tls::rustls_connector::config::validate_alpn_protocols;

// ---- Wire-level ClientHello / ServerHello helpers ----

pub(super) struct CapturedClientHello {
    pub(super) sni_entries: Option<Vec<(u8, Vec<u8>)>>,
    alpn_protocols: Option<Vec<Vec<u8>>>,
}

fn parse_client_hello_extensions(record: &[u8]) -> CapturedClientHello {
    assert!(record.len() >= 9, "record too short for TLS ClientHello");
    assert_eq!(record[0], 0x16, "expected TLS Handshake record");
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let hs = &record[5..5 + rec_len];
    assert_eq!(hs[0], 0x01, "expected ClientHello handshake message");
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body = &hs[4..4 + hs_len];

    // client_version (2) + random (32)
    let mut pos = 34;
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;

    let mut sni_entries = None;
    let mut alpn_protocols = None;

    if pos < body.len() {
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos + exts_len;
        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            if ext_type == 0x0000 {
                // server_name(0)
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                assert_eq!(list_len + 2, ext_data.len());
                let mut entries = Vec::new();
                let mut i = 2;
                while i < ext_data.len() {
                    let name_type = ext_data[i];
                    let name_len = u16::from_be_bytes([ext_data[i + 1], ext_data[i + 2]]) as usize;
                    i += 3;
                    entries.push((name_type, ext_data[i..i + name_len].to_vec()));
                    i += name_len;
                }
                sni_entries = Some(entries);
            } else if ext_type == 0x0010 {
                // application_layer_protocol_negotiation(16)
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                assert_eq!(list_len + 2, ext_data.len());
                let mut protos = Vec::new();
                let mut i = 2;
                while i < ext_data.len() {
                    let proto_len = ext_data[i] as usize;
                    i += 1;
                    protos.push(ext_data[i..i + proto_len].to_vec());
                    i += proto_len;
                }
                alpn_protocols = Some(protos);
            }
        }
    }

    CapturedClientHello {
        sni_entries,
        alpn_protocols,
    }
}

pub(super) fn capture_client_hello(
    config: Arc<rustls::ClientConfig>,
    server_name: &str,
) -> CapturedClientHello {
    let parsed = crate::tls::parse_server_name(server_name).expect("valid server name");
    let mut conn = rustls::ClientConnection::new(config, parsed).expect("client connection");
    let mut wire = Vec::new();
    conn.write_tls(&mut wire).expect("write ClientHello");
    parse_client_hello_extensions(&wire)
}

pub(super) fn signed_cert_for_names(
    ca_params: &rcgen::CertificateParams,
    ca_key: &rcgen::KeyPair,
    names: Vec<String>,
) -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let mut params = rcgen::CertificateParams::new(names).unwrap();
    params.is_ca = rcgen::IsCa::NoCa;
    let key = rcgen::KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
    let cert = params.signed_by(&key, &issuer).unwrap();
    (
        vec![rustls::pki_types::CertificateDer::from(cert.der().to_vec())],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
}

/// Rewrite the ALPN extension payload inside the first TLS 1.2 ServerHello
/// handshake record so wire-level RFC 7301 violations can be tested cleanly.
fn splice_tls12_server_hello_alpn(server_flight: &[u8], new_alpn_ext_data: &[u8]) -> Vec<u8> {
    assert_eq!(server_flight[0], 0x16, "expected TLS Handshake record");
    let rec_len = u16::from_be_bytes([server_flight[3], server_flight[4]]) as usize;
    let rec_payload = &server_flight[5..5 + rec_len];
    assert_eq!(rec_payload[0], 0x02, "expected ServerHello");
    let sh_len = ((rec_payload[1] as usize) << 16)
        | ((rec_payload[2] as usize) << 8)
        | (rec_payload[3] as usize);
    let sh_body = &rec_payload[4..4 + sh_len];

    // server_version (2) + random (32) + session_id (1 + len) + cipher_suite (2) + compression (1)
    let mut pos = 34;
    let sid_len = sh_body[pos] as usize;
    pos += 1 + sid_len + 3;
    let exts_len = u16::from_be_bytes([sh_body[pos], sh_body[pos + 1]]) as usize;
    let exts_start = pos + 2;
    let exts_end = exts_start + exts_len;

    let mut rebuilt_exts = Vec::new();
    let mut cursor = exts_start;
    let mut replaced = false;
    while cursor + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([sh_body[cursor], sh_body[cursor + 1]]);
        let ext_len = u16::from_be_bytes([sh_body[cursor + 2], sh_body[cursor + 3]]) as usize;
        let data_start = cursor + 4;
        let data_end = data_start + ext_len;
        if ext_type == 0x0010 {
            rebuilt_exts.extend_from_slice(&0x0010u16.to_be_bytes());
            rebuilt_exts.extend_from_slice(&(new_alpn_ext_data.len() as u16).to_be_bytes());
            rebuilt_exts.extend_from_slice(new_alpn_ext_data);
            replaced = true;
        } else {
            rebuilt_exts.extend_from_slice(&sh_body[cursor..data_end]);
        }
        cursor = data_end;
    }
    assert!(replaced, "ServerHello did not contain an ALPN extension");

    let mut new_sh_body = Vec::new();
    new_sh_body.extend_from_slice(&sh_body[..pos]);
    new_sh_body.extend_from_slice(&(rebuilt_exts.len() as u16).to_be_bytes());
    new_sh_body.extend_from_slice(&rebuilt_exts);

    let mut new_rec_payload = vec![
        0x02,
        ((new_sh_body.len() >> 16) & 0xff) as u8,
        ((new_sh_body.len() >> 8) & 0xff) as u8,
        (new_sh_body.len() & 0xff) as u8,
    ];
    new_rec_payload.extend_from_slice(&new_sh_body);
    new_rec_payload.extend_from_slice(&rec_payload[4 + sh_len..]);

    let mut out = Vec::new();
    out.extend_from_slice(&server_flight[..3]);
    out.extend_from_slice(&(new_rec_payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&new_rec_payload);
    out.extend_from_slice(&server_flight[5 + rec_len..]);
    out
}

// ---- ALPN negotiation tests ----

#[tokio::test]
async fn alpn_h2_negotiated() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);

    let mut client_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = RustlsConnector::new(Arc::new(client_cfg));

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );

    let tls_stream = client_result.unwrap();
    assert_eq!(
        RustlsConnector::negotiated_protocol(&tls_stream.tls),
        Some(AlpnProtocol::H2)
    );
}

#[tokio::test]
async fn alpn_h1_negotiated() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);

    let mut client_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = RustlsConnector::new(Arc::new(client_cfg));

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );

    let tls_stream = client_result.unwrap();
    assert_eq!(
        RustlsConnector::negotiated_protocol(&tls_stream.tls),
        Some(AlpnProtocol::H1)
    );
}

#[tokio::test]
async fn alpn_none_when_not_configured() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let srv_cfg = server_config(certs, key);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );

    let tls_stream = client_result.unwrap();
    assert_eq!(RustlsConnector::negotiated_protocol(&tls_stream.tls), None);
}

#[tokio::test]
async fn default_alpn_negotiates_h2() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("configured rustls provider does not support the default TLS versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    // Uses default ALPN from danger_accept_invalid_certs — no manual config
    let connector = RustlsConnector::danger_accept_invalid_certs();

    let (client_result, _) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );

    let tls_stream = client_result.unwrap();
    assert_eq!(
        RustlsConnector::negotiated_protocol(&tls_stream.tls),
        Some(AlpnProtocol::H2),
    );
}

#[test]
fn default_alpn_set_on_all_constructors() {
    install_crypto_provider();
    let c = RustlsConnector::danger_accept_invalid_certs();
    assert_eq!(
        c.config().alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert!(c.config().enable_sni);
    assert!(c.config().check_selected_alpn);

    let c = RustlsConnector::with_webpki_roots();
    assert_eq!(
        c.config().alpn_protocols,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert!(c.config().enable_sni);
    assert!(c.config().check_selected_alpn);
}

//= references/rfc/rfc7301.txt#section-3.1
//= type=test
//# The "extension_data" field of the
//# ("application_layer_protocol_negotiation(16)") extension SHALL
//# contain a "ProtocolNameList" value.
//#
//# opaque ProtocolName<1..2^8-1>;
//#
//# struct {
//#     ProtocolName protocol_name_list<2..2^16-1>
//# } ProtocolNameList;
//
//= references/rfc/rfc7301.txt#section-3.1
//= type=test
//# "ProtocolNameList" contains the list of protocols advertised by the
//# client, in descending order of preference.  Protocols are named by
//# IANA-registered, opaque, non-empty byte strings, as described further
//# in Section 6 ("IANA Considerations") of this document.  Empty strings
//# MUST NOT be included and byte strings MUST NOT be truncated.
#[tokio::test]
async fn alpn_validation_rejects_empty_oversized_and_overflowing_lists() {
    install_crypto_provider();

    // Empty protocol name must be rejected rather than panicking or encoding length 0.
    let err = validate_alpn_protocols(&[Vec::new()]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    let err = validate_alpn_protocols(&[b"h2".to_vec(), Vec::new()]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // 256-byte protocol name exceeds opaque ProtocolName<1..2^8-1> and must not be truncated.
    let err = validate_alpn_protocols(&[vec![b'a'; 256]]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // ProtocolNameList total encoded bytes > 65535 must be rejected.
    let overflowing = vec![vec![b'p'; 255]; 257];
    let err = validate_alpn_protocols(&overflowing).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // Boundary valid values: 1-byte and 255-byte protocol names succeed untruncated.
    let boundary = vec![b"x".to_vec(), vec![b'z'; 255]];
    validate_alpn_protocols(&boundary).expect("1-byte and 255-byte ALPN names are valid");
    let mut cfg = RustlsConnector::danger_accept_invalid_certs()
        .config()
        .as_ref()
        .clone();
    cfg.alpn_protocols = boundary.clone();
    let captured = capture_client_hello(Arc::new(cfg), "example.com");
    assert_eq!(captured.alpn_protocols, Some(boundary));

    // Connecting with an invalid empty ALPN token fails cleanly with InvalidInput.
    let mut bad_connector = RustlsConnector::danger_accept_invalid_certs();
    bad_connector.config_mut().alpn_protocols = vec![b"h2".to_vec(), Vec::new()];
    let (client_io, _server_io) = tokio::io::duplex(4096);
    let err = bad_connector
        .connect("example.com", TokioIo::new(client_io))
        .await
        .err()
        .expect("empty ALPN token must fail connect");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // Connecting with an overlong (>255-byte) ALPN token fails cleanly with InvalidInput.
    let mut overlong_connector = RustlsConnector::danger_accept_invalid_certs();
    overlong_connector.config_mut().alpn_protocols = vec![vec![b'x'; 256]];
    let (client_io, _server_io) = tokio::io::duplex(4096);
    let err = overlong_connector
        .connect("example.com", TokioIo::new(client_io))
        .await
        .err()
        .expect("256-byte ALPN token must fail connect");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

//= references/rfc/rfc7301.txt#section-3.1
//= type=test
//# A new extension type ("application_layer_protocol_negotiation(16)")
//# is defined and MAY be included by the client in its "ClientHello"
//# message.
//
//= references/rfc/rfc7301.txt#section-6
//= type=test
//# Protocol:  HTTP/1.1
//# Identification Sequence:
//#    0x68 0x74 0x74 0x70 0x2f 0x31 0x2e 0x31 ("http/1.1")
//# Reference:  [RFC7230]
#[test]
fn alpn_client_hello_wire_order_and_omission() {
    install_crypto_provider();
    const IANA_HTTP11_BYTES: &[u8] = &[0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31];

    // Default config advertises h2 before http/1.1 using exact IANA octets.
    let default_cfg = Arc::clone(RustlsConnector::with_webpki_roots().config());
    let captured = capture_client_hello(default_cfg, "example.com");
    assert_eq!(
        captured.alpn_protocols,
        Some(vec![b"h2".to_vec(), IANA_HTTP11_BYTES.to_vec()])
    );

    // Custom protocol lists preserve exact preference order (h1-only, h2-only, h3, dot).
    for list in [
        vec![IANA_HTTP11_BYTES.to_vec()],
        vec![b"h2".to_vec()],
        vec![b"h3".to_vec()],
        vec![b"dot".to_vec()],
        vec![IANA_HTTP11_BYTES.to_vec(), b"h2".to_vec()],
    ] {
        let mut cfg = RustlsConnector::with_webpki_roots()
            .config()
            .as_ref()
            .clone();
        cfg.alpn_protocols = list.clone();
        let captured = capture_client_hello(Arc::new(cfg), "example.com");
        assert_eq!(captured.alpn_protocols, Some(list));
    }

    // Empty alpn_protocols omits extension 16 from ClientHello.
    let mut no_alpn = RustlsConnector::with_webpki_roots()
        .config()
        .as_ref()
        .clone();
    no_alpn.alpn_protocols.clear();
    let captured = capture_client_hello(Arc::new(no_alpn), "example.com");
    assert_eq!(captured.alpn_protocols, None);
}

//= references/rfc/rfc7301.txt#section-3.2
//= type=test
//# In the event that the server supports no
//# protocols that the client advertises, then the server SHALL respond
//# with a fatal "no_application_protocol" alert.
#[tokio::test]
async fn alpn_disjoint_protocols_fails_with_no_application_protocol_alert() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let mut connector = RustlsConnector::danger_accept_invalid_certs();
    connector.config_mut().alpn_protocols = vec![b"h2".to_vec()];

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);

    let server_task = async {
        let mut tls = rustls::ServerConnection::new(srv_cfg).unwrap();
        let mut saw_error = false;
        while tls.is_handshaking() {
            if tls.wants_read() {
                let n = std::future::poll_fn(|cx| srv_read_tls(&mut tls, &mut server_stream, cx))
                    .await
                    .unwrap();
                if n == 0 {
                    break;
                }
                if tls.process_new_packets().is_err() {
                    saw_error = true;
                    while tls.wants_write() {
                        let _ = std::future::poll_fn(|cx| {
                            srv_write_tls(&mut tls, &mut server_stream, cx)
                        })
                        .await;
                    }
                    let _ = std::future::poll_fn(|cx| Pin::new(&mut server_stream).poll_flush(cx))
                        .await;
                    break;
                }
            }
        }
        saw_error
    };

    let (client_result, server_rejected) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        server_task,
    );
    assert!(server_rejected, "server should reject disjoint ALPN");
    let err = client_result
        .err()
        .expect("client must fail on no_application_protocol alert");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let rustls_err = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
        .expect("expected wrapped rustls::Error");
    assert_eq!(
        *rustls_err,
        rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)
    );
}

//= references/rfc/rfc7301.txt#section-3.2
//= type=test
//# The protocol identified in the
//# "application_layer_protocol_negotiation" extension type in the
//# ServerHello SHALL be definitive for the connection, until
//# renegotiated.  The server SHALL NOT respond with a selected protocol
//# and subsequently use a different protocol for application data
//# exchange.
#[tokio::test]
async fn alpn_negotiated_http_protocol_rejects_unrecognized_and_unoffered() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();

    // 1. Unrecognized ALPN protocol ("dot") is rejected by negotiated_http_protocol.
    let mut dot_srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key.clone_key())
        .unwrap();
    dot_srv_cfg.alpn_protocols = vec![b"dot".to_vec()];
    let mut dot_client = RustlsConnector::danger_accept_invalid_certs();
    dot_client.config_mut().alpn_protocols = vec![b"dot".to_vec()];

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let (client_res, _) = tokio::join!(
        client_connect(&dot_client, TokioIo::new(client_io)),
        do_server_handshake(Arc::new(dot_srv_cfg), &mut server_stream),
    );
    let tls_stream = client_res.unwrap();
    assert_eq!(
        RustlsConnector::negotiated_http_protocol(tls_stream.tls_connection()),
        Err(&b"dot"[..])
    );

    // 2. Server selecting an ALPN protocol the client did NOT offer ("h2" when
    // client only offered "http/1.1") is aborted during handshake.
    let mut h1_srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    h1_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let mut h1_client = RustlsConnector::danger_accept_invalid_certs();
    h1_client.config_mut().alpn_protocols = vec![b"http/1.1".to_vec()];

    let (client_io, server_io) = tokio::io::duplex(16384);
    let (mut srv_read, mut srv_write) = tokio::io::split(server_io);

    let mitm_server = async {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut srv = rustls::ServerConnection::new(Arc::new(h1_srv_cfg)).unwrap();
        let mut buf = [0u8; 4096];
        let n = srv_read.read(&mut buf).await.unwrap();
        let mut slice = &buf[..n];
        srv.read_tls(&mut slice).unwrap();
        srv.process_new_packets().unwrap();
        let mut flight = Vec::new();
        srv.write_tls(&mut flight).unwrap();
        // Splice ServerHello ALPN to select unoffered "h2" ([0x00, 0x03, 0x02, b'h', b'2']).
        let mutated = splice_tls12_server_hello_alpn(&flight, &[0x00, 0x03, 0x02, b'h', b'2']);
        srv_write.write_all(&mutated).await.unwrap();
        srv_write.flush().await.unwrap();
        let _ = srv_read.read(&mut buf).await;
    };

    let (client_res, ()) = tokio::join!(
        client_connect(&h1_client, TokioIo::new(client_io)),
        mitm_server,
    );
    let err = client_res
        .err()
        .expect("unoffered ServerHello ALPN must abort handshake");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

//= references/rfc/rfc7301.txt#section-3.1
//= type=test
//# The "extension_data"
//# field of the ("application_layer_protocol_negotiation(16)") extension
//# is structured the same as described above for the client
//# "extension_data", except that the "ProtocolNameList" MUST contain
//# exactly one "ProtocolName".
#[tokio::test]
async fn alpn_server_hello_multiple_protocol_names_rejected() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let connector = RustlsConnector::danger_accept_invalid_certs();
    let (client_io, server_io) = tokio::io::duplex(16384);
    let (mut srv_read, mut srv_write) = tokio::io::split(server_io);

    let mitm_server = async {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut srv = rustls::ServerConnection::new(Arc::new(srv_cfg)).unwrap();
        let mut buf = [0u8; 4096];
        let n = srv_read.read(&mut buf).await.unwrap();
        let mut slice = &buf[..n];
        srv.read_tls(&mut slice).unwrap();
        srv.process_new_packets().unwrap();
        let mut flight = Vec::new();
        srv.write_tls(&mut flight).unwrap();
        // Replace ServerHello ALPN with TWO entries: "http/1.1" and "h2".
        let mut two_entries = Vec::new();
        let body_len = (1 + b"http/1.1".len() + 1 + b"h2".len()) as u16;
        two_entries.extend_from_slice(&body_len.to_be_bytes());
        two_entries.push(b"http/1.1".len() as u8);
        two_entries.extend_from_slice(b"http/1.1");
        two_entries.push(b"h2".len() as u8);
        two_entries.extend_from_slice(b"h2");
        let mutated = splice_tls12_server_hello_alpn(&flight, &two_entries);
        srv_write.write_all(&mutated).await.unwrap();
        srv_write.flush().await.unwrap();
        let _ = srv_read.read(&mut buf).await;
    };

    let (client_res, ()) = tokio::join!(
        client_connect(&connector, TokioIo::new(client_io)),
        mitm_server,
    );
    let err = client_res
        .err()
        .expect("ServerHello with two ALPN entries must be rejected");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

//= references/rfc/rfc7301.txt#section-3.1
//= type=test
//# Unlike many other TLS extensions, this extension does not establish
//# properties of the session, only of the connection.  When session
//# resumption or session tickets [RFC5077] are used, the previous
//# contents of this extension are irrelevant, and only the values in the
//# new handshake messages are considered.
#[tokio::test]
async fn alpn_session_resumption_uses_new_handshake_protocol() {
    install_crypto_provider();
    let (certs, key) = self_signed_cert();

    // Server supports both h2 and http/1.1 with its shared TLS 1.3 session store.
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);

    let mut client_cfg1 = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    client_cfg1.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector1 = RustlsConnector::new(Arc::new(client_cfg1));

    let (client_io, server_io) = tokio::io::duplex(16384);
    let mut server_stream = TokioIo::new(server_io);
    let (client_res1, mut srv_conn1) = tokio::join!(
        connector1.connect("localhost", TokioIo::new(client_io)),
        do_server_handshake(Arc::clone(&srv_cfg), &mut server_stream),
    );
    let mut tls1 = client_res1.unwrap();
    assert_eq!(
        RustlsConnector::negotiated_http_protocol(tls1.tls_connection()),
        Ok(Some(AlpnProtocol::H2))
    );
    // Read post-handshake TLS 1.3 NewSessionTicket messages by exchanging 1 byte.
    server_write(&mut srv_conn1, &mut server_stream, b"ok")
        .await
        .unwrap();
    let mut tmp = [0u8; 8];
    let mut read_buf = rt::ReadBuf::new(&mut tmp);
    std::future::poll_fn(|cx| Pin::new(&mut tls1).poll_read(cx, read_buf.unfilled()))
        .await
        .unwrap();
    assert_eq!(read_buf.filled(), b"ok");

    // Second connection: resume same session, but offer only "http/1.1".
    // Clone the ClientConfig so the verifier Arc and session store are shared,
    // changing only the offered ALPN list for the resumed handshake.
    let mut client_cfg2 = connector1.config().as_ref().clone();
    client_cfg2.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector2 = RustlsConnector::new(Arc::new(client_cfg2));

    let (client_io2, server_io2) = tokio::io::duplex(16384);
    let mut server_stream2 = TokioIo::new(server_io2);
    let (client_res2, _srv_conn2) = tokio::join!(
        connector2.connect("localhost", TokioIo::new(client_io2)),
        do_server_handshake(srv_cfg, &mut server_stream2),
    );
    let tls2 = client_res2.unwrap();
    assert_eq!(
        tls2.tls_connection().handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    assert_eq!(
        RustlsConnector::negotiated_http_protocol(tls2.tls_connection()),
        Ok(Some(AlpnProtocol::H1))
    );
}

// ---- RFC 6066 §3 SNI wire and handshake tests ----

//= references/rfc/rfc6066.txt#section-3
//= type=test
//# The ServerNameList MUST NOT contain more than one name of the same
//# name_type.
//
//= references/rfc/rfc6066.txt#section-3
//= type=test
//# It is RECOMMENDED that clients include an extension of type
//# "server_name" in the client hello whenever they locate a server by a
//# supported name type.
#[tokio::test]
async fn sni_wire_single_host_name_and_enable_sni_toggle() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let (certs, key) = signed_cert_for_names(&ca_params, &ca_key, vec!["sni.example".into()]);
    let srv_cfg = server_config(certs, key);

    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(rustls::pki_types::CertificateDer::from(
            ca_cert.der().to_vec(),
        ))
        .unwrap();

    // Default enable_sni = true: sends exactly one host_name(0) entry.
    let connector = RustlsConnector::build_configured(
        root_store.clone(),
        &[&rustls::version::TLS13],
        vec![],
        false,
        None,
    )
    .unwrap();
    let captured = capture_client_hello(Arc::clone(connector.config()), "sni.example");
    assert_eq!(
        captured.sni_entries,
        Some(vec![(0u8, b"sni.example".to_vec())])
    );

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let (client_res, srv_conn) = tokio::join!(
        connector.connect("sni.example", TokioIo::new(client_io)),
        do_server_handshake(Arc::clone(&srv_cfg), &mut server_stream),
    );
    client_res.expect("verified SNI handshake should succeed");
    assert_eq!(srv_conn.server_name(), Some("sni.example"));

    // enable_sni = false: omits server_name extension while still verifying cert SAN.
    let mut no_sni = connector.clone();
    no_sni.config_mut().enable_sni = false;
    let captured_no_sni = capture_client_hello(Arc::clone(no_sni.config()), "sni.example");
    assert_eq!(captured_no_sni.sni_entries, None);

    let (client_io, server_io) = tokio::io::duplex(8192);
    let mut server_stream = TokioIo::new(server_io);
    let (client_res, srv_conn) = tokio::join!(
        no_sni.connect("sni.example", TokioIo::new(client_io)),
        do_server_handshake(srv_cfg, &mut server_stream),
    );
    client_res.expect("handshake with enable_sni=false still verifies cert");
    assert_eq!(srv_conn.server_name(), None);
}

//= references/rfc/rfc6066.txt#section-3
//= type=test
//# "HostName" contains the fully qualified DNS hostname of the server,
//# as understood by the client.  The hostname is represented as a byte
//# string using ASCII encoding without a trailing dot.  This allows the
//# support of internationalized domain names through the use of A-labels
//# defined in [RFC5890].  DNS hostnames are case-insensitive.  The
//# algorithm to compare hostnames is described in [RFC5890], Section
//# 2.3.2.4.
#[tokio::test]
async fn sni_strips_trailing_dot_normalizes_case_and_encodes_idna_a_labels() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let (certs, key) = signed_cert_for_names(
        &ca_params,
        &ca_key,
        vec!["example.com".into(), "xn--bcher-kva.example".into()],
    );
    let srv_cfg = server_config(certs.clone(), key);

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

    for (input, expected_sni) in [
        ("example.com.", "example.com"),
        ("EXAMPLE.COM.", "example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("bücher.example.", "xn--bcher-kva.example"),
    ] {
        let captured = capture_client_hello(Arc::clone(connector.config()), input);
        assert_eq!(
            captured.sni_entries,
            Some(vec![(0u8, expected_sni.as_bytes().to_vec())]),
            "wire SNI for `{input}`"
        );

        let (client_io, server_io) = tokio::io::duplex(8192);
        let mut server_stream = TokioIo::new(server_io);
        let (client_res, srv_conn) = tokio::join!(
            connector.connect(input, TokioIo::new(client_io)),
            do_server_handshake(Arc::clone(&srv_cfg), &mut server_stream),
        );
        client_res.unwrap_or_else(|e| panic!("handshake for `{input}` failed: {e}"));
        assert_eq!(srv_conn.server_name(), Some(expected_sni));
    }

    // Coalescing verifier applies the exact same normalization.
    assert!(connector.verifies_origin(&certs, "example.com."));
    assert!(connector.verifies_origin(&certs, "EXAMPLE.COM."));
    assert!(connector.verifies_origin(&certs, "bücher.example"));
    assert!(connector.verifies_origin(&certs, "bücher.example."));
    assert!(!connector.verifies_origin(&certs, "example.com.."));
}

//= references/rfc/rfc6066.txt#section-3
//= type=test
//# Literal IPv4 and IPv6 addresses are not permitted in "HostName".
#[tokio::test]
async fn sni_omitted_for_ipv4_and_ipv6_literals_while_verifying_ip_sans() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let (certs, key) = signed_cert_for_names(
        &ca_params,
        &ca_key,
        vec!["127.0.0.1".into(), "::1".into(), "fe80::1".into()],
    );
    let srv_cfg = server_config(certs.clone(), key);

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

    for host in [
        "127.0.0.1",
        "::1",
        "[::1]",
        "[fe80::1%eth0]",
        "[fe80::1%25eth0]",
    ] {
        let captured = capture_client_hello(Arc::clone(connector.config()), host);
        assert_eq!(
            captured.sni_entries, None,
            "IP literal `{host}` must not emit SNI HostName"
        );

        let (client_io, server_io) = tokio::io::duplex(8192);
        let mut server_stream = TokioIo::new(server_io);
        let (client_res, srv_conn) = tokio::join!(
            connector.connect(host, TokioIo::new(client_io)),
            do_server_handshake(Arc::clone(&srv_cfg), &mut server_stream),
        );
        client_res.unwrap_or_else(|e| panic!("IP SAN handshake for `{host}` failed: {e}"));
        assert_eq!(srv_conn.server_name(), None);
        assert!(connector.verifies_origin(&certs, host));
    }
}

//= references/rfc/rfc6066.txt#section-3
//= type=test
//# The client SHOULD
//# include the same server_name extension in the session resumption
//# request as it did in the full handshake that established the session.
#[tokio::test]
async fn sni_preserved_across_session_resumption() {
    install_crypto_provider();
    let (ca_params, ca_key, ca_cert) = ca_cert_and_key();
    let (certs, key) = signed_cert_for_names(&ca_params, &ca_key, vec!["resume.example".into()]);

    let srv_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    );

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

    // First connection: full handshake.
    let (client_io, server_io) = tokio::io::duplex(16384);
    let mut server_stream = TokioIo::new(server_io);
    let (client_res1, mut srv_conn1) = tokio::join!(
        connector.connect("resume.example", TokioIo::new(client_io)),
        do_server_handshake(Arc::clone(&srv_cfg), &mut server_stream),
    );
    let mut tls1 = client_res1.unwrap();
    assert_eq!(srv_conn1.server_name(), Some("resume.example"));
    server_write(&mut srv_conn1, &mut server_stream, b"go")
        .await
        .unwrap();
    let mut tmp = [0u8; 8];
    let mut read_buf = rt::ReadBuf::new(&mut tmp);
    std::future::poll_fn(|cx| Pin::new(&mut tls1).poll_read(cx, read_buf.unfilled()))
        .await
        .unwrap();
    assert_eq!(read_buf.filled(), b"go");

    // Second connection: resumed handshake sends the identical SNI extension.
    let (client_io2, server_io2) = tokio::io::duplex(16384);
    let mut server_stream2 = TokioIo::new(server_io2);
    let (client_res2, srv_conn2) = tokio::join!(
        connector.connect("resume.example", TokioIo::new(client_io2)),
        do_server_handshake(srv_cfg, &mut server_stream2),
    );
    let tls2 = client_res2.unwrap();
    assert_eq!(
        tls2.tls_connection().handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    );
    assert_eq!(srv_conn2.server_name(), Some("resume.example"));
}
