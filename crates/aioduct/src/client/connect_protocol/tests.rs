use std::cell::RefCell;
use std::future::pending;
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use hyper::client::conn::http1;
use hyper::rt::{Read, ReadBufCursor, Write};

use crate::body::BoxBodyLocal;
use crate::observer::{
    ConnectionObservation, ConnectionObservationEvent, Interest, NoopRequestObservation, Observer,
    RequestInfo,
};

use super::*;

#[derive(Default)]
struct MockObservation {
    #[cfg(feature = "rustls")]
    phases: RefCell<Vec<&'static str>>,
    failures: RefCell<Vec<String>>,
}

impl ProtocolObservation for MockObservation {
    #[cfg(feature = "rustls")]
    fn emit_tls_phase_started(&self) {
        self.phases.borrow_mut().push("started");
    }

    #[cfg(feature = "rustls")]
    fn emit_tls_phase_completed(&self) {
        self.phases.borrow_mut().push("completed");
    }

    fn establishment_failed(&self, error: &AioductError) {
        self.failures.borrow_mut().push(error.to_string());
    }
}

struct RecordingObserver {
    interest: Interest,
    events: Arc<Mutex<Vec<String>>>,
}

impl RecordingObserver {
    fn new(interest: Interest) -> (Self, Arc<Mutex<Vec<String>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                interest,
                events: Arc::clone(&events),
            },
            events,
        )
    }
}

struct RecordingConnectionObservation {
    events: Arc<Mutex<Vec<String>>>,
}

impl ConnectionObservation for RecordingConnectionObservation {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        let label = match event {
            ConnectionObservationEvent::PhaseStarted { phase, .. } => {
                format!("started:{phase:?}")
            }
            ConnectionObservationEvent::PhaseCompleted { phase, .. } => {
                format!("completed:{phase:?}")
            }
            ConnectionObservationEvent::EstablishmentFailed { error, .. } => {
                format!("failed:{error}")
            }
            ConnectionObservationEvent::Established {
                connection,
                version,
                ..
            } => format!("established:{connection:?}:{version:?}"),
            other => format!("other:{other:?}"),
        };
        self.events.lock().unwrap().push(label);
    }
}

impl Observer for RecordingObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = RecordingConnectionObservation;

    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<Self::Context>,
    ) -> (Interest, Self::Observation) {
        (Interest::default(), NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (
            self.interest,
            RecordingConnectionObservation {
                events: Arc::clone(&self.events),
            },
        )
    }
}

struct PendingIo;

impl Read for PendingIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl Write for PendingIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

fn make_local_h1_pooled() -> PooledConnection<BoxBodyLocal> {
    let mut cx = Context::from_waker(Waker::noop());
    let mut handshake = pin!(http1::handshake::<_, BoxBodyLocal>(PendingIo));
    let Poll::Ready(Ok((sender, _conn))) = handshake.as_mut().poll(&mut cx) else {
        panic!("http1 handshake on PendingIo should complete synchronously");
    };
    PooledConnection::new_h1(sender)
}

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
fn fail_establishment_notifies_observer_and_returns_error() {
    let obs = MockObservation::default();
    let err = fail_establishment(Some(&obs), AioductError::Tls("boom".into()));
    assert!(matches!(err, AioductError::Tls(_)));
    assert_eq!(obs.failures.borrow().len(), 1);
    assert!(obs.failures.borrow()[0].contains("boom"));
}

#[test]
fn fail_establishment_with_none_observer_passes_error_through() {
    let err = fail_establishment::<MockObservation>(None, AioductError::Tls("boom".into()));
    assert!(matches!(err, AioductError::Tls(_)));
}

#[test]
fn fail_group_establishment_drains_group_before_notifying_observer() {
    let mut cx = Context::from_waker(Waker::noop());
    let group = TaskGroup::default();
    let mut tracked = Box::pin(group.track(pending::<()>()).unwrap());
    let obs = MockObservation::default();

    let mut fail_fut = pin!(fail_group_establishment(
        &group,
        Some(&obs),
        AioductError::Tls("handshake failed".into()),
    ));
    assert!(fail_fut.as_mut().poll(&mut cx).is_pending());
    assert!(
        obs.failures.borrow().is_empty(),
        "establishment_failed must not fire until tracked tasks drain"
    );
    // Closing the group cancels tracked tasks on their next poll.
    assert!(tracked.as_mut().poll(&mut cx).is_ready());
    drop(tracked);

    let Poll::Ready(err) = fail_fut.as_mut().poll(&mut cx) else {
        panic!("fail_group_establishment should complete once group drains");
    };
    assert!(matches!(err, AioductError::Tls(_)));
    assert_eq!(obs.failures.borrow().len(), 1);
    assert!(obs.failures.borrow()[0].contains("handshake failed"));

    let empty_group = TaskGroup::default();
    let mut no_obs_fut = pin!(fail_group_establishment::<MockObservation>(
        &empty_group,
        None,
        AioductError::Tls("no observer".into()),
    ));
    assert!(matches!(
        no_obs_fut.as_mut().poll(&mut cx),
        Poll::Ready(AioductError::Tls(_))
    ));
}

#[test]
fn configure_h2_builder_applies_optional_config() {
    #[derive(Clone, Debug)]
    struct TestExec;

    let default_builder = configure_h2_builder(TestExec, None);
    let configured = Http2Config::new().max_concurrent_reset_streams(7);
    let configured_builder = configure_h2_builder(TestExec, Some(&configured));

    let default_dbg = format!("{default_builder:?}");
    let configured_dbg = format!("{configured_builder:?}");
    assert_ne!(default_dbg, configured_dbg);
    assert!(configured_dbg.contains("7"), "{configured_dbg}");
}

#[test]
fn attach_local_observation_emits_established_with_metrics_association() {
    let (observer, events) = RecordingObserver::new(Interest::CONNECTION_LIFECYCLE);
    let owner = LocalConnectionObservationOwner::local(&observer).unwrap();

    let mut pooled = make_local_h1_pooled();
    attach_local_observation(&mut pooled, Some(owner));
    let association = pooled.metrics.association();
    {
        let recorded = events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0], format!("established:{association:?}:HTTP/1.1"));
    }

    let mut unobserved = make_local_h1_pooled();
    attach_local_observation(&mut unobserved, None);
    assert_eq!(events.lock().unwrap().len(), 1);

    // An establishment-only observer receives `Established` and unregisters
    // so subsequent close events are not delivered.
    let (est_observer, est_events) = RecordingObserver::new(Interest::CONNECTION_ESTABLISHMENT);
    let est_owner = LocalConnectionObservationOwner::local(&est_observer).unwrap();
    let mut est_pooled = make_local_h1_pooled();
    attach_local_observation(&mut est_pooled, Some(est_owner));
    let est_association = est_pooled.metrics.association();
    est_pooled.metrics.observe_closed(None);
    let est_recorded = est_events.lock().unwrap();
    assert_eq!(
        *est_recorded,
        vec![format!("established:{est_association:?}:HTTP/1.1")]
    );
}

#[test]
fn protocol_observation_delegates_on_send_and_local_owners() {
    let (send_interested, send_events) = RecordingObserver::new(Interest::CONNECTION_ESTABLISHMENT);
    let send_owner = ConnectionObservationOwner::send(&send_interested).unwrap();
    #[cfg(feature = "rustls")]
    {
        send_owner.emit_tls_phase_started();
        send_owner.emit_tls_phase_completed();
    }
    ProtocolObservation::establishment_failed(&send_owner, &AioductError::Tls("send".into()));
    let send_recorded = send_events.lock().unwrap().clone();
    #[cfg(feature = "rustls")]
    assert_eq!(
        send_recorded,
        vec![
            "started:TlsHandshake".to_owned(),
            "completed:TlsHandshake".to_owned(),
            "failed:TLS error: send".to_owned(),
        ]
    );
    #[cfg(not(feature = "rustls"))]
    assert_eq!(send_recorded, vec!["failed:TLS error: send".to_owned()]);

    let (local_interested, local_events) =
        RecordingObserver::new(Interest::CONNECTION_ESTABLISHMENT);
    let local_owner = LocalConnectionObservationOwner::local(&local_interested).unwrap();
    #[cfg(feature = "rustls")]
    {
        local_owner.emit_tls_phase_started();
        local_owner.emit_tls_phase_completed();
    }
    ProtocolObservation::establishment_failed(&local_owner, &AioductError::Tls("local".into()));
    let local_recorded = local_events.lock().unwrap().clone();
    #[cfg(feature = "rustls")]
    assert_eq!(
        local_recorded,
        vec![
            "started:TlsHandshake".to_owned(),
            "completed:TlsHandshake".to_owned(),
            "failed:TLS error: local".to_owned(),
        ]
    );
    #[cfg(not(feature = "rustls"))]
    assert_eq!(local_recorded, vec!["failed:TLS error: local".to_owned()]);

    let (lifecycle_only, suppressed_events) =
        RecordingObserver::new(Interest::CONNECTION_LIFECYCLE);
    let send_suppressed = ConnectionObservationOwner::send(&lifecycle_only).unwrap();
    let local_suppressed = LocalConnectionObservationOwner::local(&lifecycle_only).unwrap();
    #[cfg(feature = "rustls")]
    {
        send_suppressed.emit_tls_phase_started();
        send_suppressed.emit_tls_phase_completed();
        local_suppressed.emit_tls_phase_started();
        local_suppressed.emit_tls_phase_completed();
    }
    ProtocolObservation::establishment_failed(
        &send_suppressed,
        &AioductError::Tls("suppressed".into()),
    );
    ProtocolObservation::establishment_failed(
        &local_suppressed,
        &AioductError::Tls("suppressed".into()),
    );
    assert!(suppressed_events.lock().unwrap().is_empty());
}

#[cfg(not(feature = "rustls"))]
#[test]
fn fail_tls_feature_missing_notifies_observer() {
    let obs = MockObservation::default();
    let err = fail_tls_feature_missing(Some(&obs));
    assert!(matches!(err, AioductError::Tls(_)));
    assert_eq!(obs.failures.borrow().len(), 1);
    assert!(obs.failures.borrow()[0].contains("rustls"));

    let err = fail_tls_feature_missing::<MockObservation>(None);
    assert!(matches!(err, AioductError::Tls(_)));
}

#[cfg(feature = "rustls")]
mod tls {
    use std::slice;

    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use rustls::{ClientConnection, ServerConfig, ServerConnection};

    use crate::tls::crypto_provider;

    use super::*;

    fn in_memory_tls_stream(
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
        let obs = MockObservation::default();
        let Err(err) = prepare_tls_connector(None, ProtocolHint::Auto, Some(&obs)) else {
            panic!("expected missing TLS connector error");
        };
        assert!(matches!(err, AioductError::Tls(_)));
        assert_eq!(obs.failures.borrow().len(), 1);
        assert!(obs.failures.borrow()[0].contains("no TLS connector configured"));

        let Err(no_obs_err) =
            prepare_tls_connector::<MockObservation>(None, ProtocolHint::Auto, None)
        else {
            panic!("expected missing TLS connector error");
        };
        assert!(matches!(no_obs_err, AioductError::Tls(_)));

        let base = RustlsConnector::with_webpki_roots();
        let default_alpn = base.config().alpn_protocols.clone();
        let default_coalesce = base.can_verify_coalesced();

        for hint in [
            ProtocolHint::Auto,
            ProtocolHint::Http3,
            ProtocolHint::AdaptiveH2c,
        ] {
            let prepared = prepare_tls_connector(Some(&base), hint, Some(&obs)).unwrap();
            assert_eq!(prepared.config().alpn_protocols, default_alpn);
        }

        for hint in [ProtocolHint::AutoHttp1, ProtocolHint::Http1] {
            let h1 = prepare_tls_connector(Some(&base), hint, Some(&obs)).unwrap();
            assert_eq!(h1.config().alpn_protocols, vec![b"http/1.1".to_vec()]);
        }

        let h2 = prepare_tls_connector(Some(&base), ProtocolHint::Http2, Some(&obs)).unwrap();
        assert_eq!(h2.config().alpn_protocols, vec![b"h2".to_vec()]);

        let h2c = prepare_tls_connector(Some(&base), ProtocolHint::H2c, Some(&obs)).unwrap();
        assert_eq!(h2c.config().alpn_protocols, vec![b"h2".to_vec()]);

        // Preparing per-request connectors must never mutate the shared base connector.
        assert_eq!(base.config().alpn_protocols, default_alpn);
        assert_eq!(base.can_verify_coalesced(), default_coalesce);
        assert_eq!(obs.failures.borrow().len(), 1);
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
    fn finish_tls_handshake_handles_alpn_peer_chain_and_observation() {
        let generated = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(generated.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(generated.signing_key.serialize_der()).unwrap();
        let duration = Duration::from_millis(19);

        // 1. H2 + ForHttp2 captures peer_chain, populates tls_info, and emits PhaseCompleted.
        let h2_stream = in_memory_tls_stream(
            &cert_der,
            key_der.clone_key(),
            &[b"h2", b"http/1.1"],
            &[b"h2"],
        );
        let obs = MockObservation::default();
        let completed = finish_tls_handshake(
            &h2_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
            Some(&obs),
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
        assert_eq!(*obs.phases.borrow(), vec!["completed"]);
        assert!(obs.failures.borrow().is_empty());

        // 2. H2 + Skip omits peer_chain while still emitting PhaseCompleted.
        let obs_skip = MockObservation::default();
        let skipped = finish_tls_handshake(
            &h2_stream,
            "localhost",
            ProtocolHint::Http2,
            duration,
            PeerChainCapture::Skip,
            Some(&obs_skip),
        )
        .unwrap();
        assert_eq!(skipped.protocol, NegotiatedTlsProtocol::Http2);
        assert!(skipped.peer_chain.is_none());
        assert_eq!(*obs_skip.phases.borrow(), vec!["completed"]);
        assert!(obs_skip.failures.borrow().is_empty());

        // 3. H1 never captures peer_chain even when PeerChainCapture::ForHttp2 is requested.
        let h1_stream = in_memory_tls_stream(
            &cert_der,
            key_der.clone_key(),
            &[b"h2", b"http/1.1"],
            &[b"http/1.1"],
        );
        let obs_h1 = MockObservation::default();
        let completed_h1 = finish_tls_handshake(
            &h1_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
            Some(&obs_h1),
        )
        .unwrap();
        assert_eq!(completed_h1.protocol, NegotiatedTlsProtocol::Http1);
        assert!(completed_h1.peer_chain.is_none());
        assert_eq!(*obs_h1.phases.borrow(), vec!["completed"]);

        // 4. No ALPN falls back to HTTP/1.1 with no peer_chain.
        let no_alpn_stream =
            in_memory_tls_stream(&cert_der, key_der.clone_key(), &[b"h2", b"http/1.1"], &[]);
        let obs_none = MockObservation::default();
        let completed_none = finish_tls_handshake(
            &no_alpn_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
            Some(&obs_none),
        )
        .unwrap();
        assert_eq!(completed_none.protocol, NegotiatedTlsProtocol::Http1);
        assert!(completed_none.peer_chain.is_none());
        assert_eq!(*obs_none.phases.borrow(), vec!["completed"]);

        // 5. Required H2 rejects both HTTP/1.1 and no-ALPN without emitting PhaseCompleted.
        for stream in [&h1_stream, &no_alpn_stream] {
            for hint in [ProtocolHint::Http2, ProtocolHint::H2c] {
                let obs_fail = MockObservation::default();
                let Err(err) = finish_tls_handshake(
                    stream,
                    "localhost",
                    hint,
                    duration,
                    PeerChainCapture::ForHttp2,
                    Some(&obs_fail),
                ) else {
                    panic!("expected required HTTP/2 ALPN rejection for hint={hint:?}");
                };
                assert!(matches!(
                    err,
                    AioductError::Unsupported(ref msg) if msg.contains("required HTTP/2 ALPN")
                ));
                assert!(obs_fail.phases.borrow().is_empty());
                assert_eq!(obs_fail.failures.borrow().len(), 1);
            }
        }

        // 6. Unknown ALPN fails before PhaseCompleted and notifies establishment_failed.
        let unknown_stream =
            in_memory_tls_stream(&cert_der, key_der, &[b"spdy/3.1"], &[b"spdy/3.1"]);
        let obs_unknown = MockObservation::default();
        let Err(err) = finish_tls_handshake(
            &unknown_stream,
            "localhost",
            ProtocolHint::Auto,
            duration,
            PeerChainCapture::ForHttp2,
            Some(&obs_unknown),
        ) else {
            panic!("expected unsupported ALPN error");
        };
        assert!(matches!(
            err,
            AioductError::Unsupported(ref msg) if msg.contains("`spdy/3.1`")
        ));
        assert!(obs_unknown.phases.borrow().is_empty());
        assert_eq!(obs_unknown.failures.borrow().len(), 1);

        // 7. observation = None succeeds and fails cleanly.
        assert!(
            finish_tls_handshake::<_, MockObservation>(
                &h2_stream,
                "localhost",
                ProtocolHint::Auto,
                duration,
                PeerChainCapture::Skip,
                None,
            )
            .is_ok()
        );
        assert!(
            finish_tls_handshake::<_, MockObservation>(
                &unknown_stream,
                "localhost",
                ProtocolHint::Auto,
                duration,
                PeerChainCapture::Skip,
                None,
            )
            .is_err()
        );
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
