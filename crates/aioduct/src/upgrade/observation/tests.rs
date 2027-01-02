use super::*;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Fact {
    Eof(Option<u64>),
    Shutdown(Option<u64>),
    Error(ChannelIoOperation, String, Option<u64>, Option<u64>),
    Detached(ChannelDetachReason, bool, bool, Option<u64>, Option<u64>),
    Started,
    Succeeded(ChannelHandoffMode, Option<String>, ConnectionAssociation),
    Failed,
    Cancelled,
}
#[derive(Clone)]
struct Recorder(Arc<Mutex<Vec<Fact>>>, Interest);
impl BodyObserver for Recorder {
    fn on_body_end(&self, _: crate::body::BodyEnd) {}

    fn sse_interest(&self) -> Interest {
        self.1
    }

    fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
        let fact = match event {
            ResponseChannelHandoffEvent::ChannelHandoffStarted { .. } => Fact::Started,
            ResponseChannelHandoffEvent::ResponseChannelHandoff {
                info, connection, ..
            } => Fact::Succeeded(info.mode, info.protocol.map(str::to_owned), *connection),
            ResponseChannelHandoffEvent::ChannelHandoffFailed { .. } => Fact::Failed,
            ResponseChannelHandoffEvent::ChannelHandoffCancelled { .. } => Fact::Cancelled,
        };
        self.0.lock().unwrap().push(fact);
    }

    fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
        let fact = match event {
            ChannelIoEvent::ReadEof { read_bytes_so_far } => Fact::Eof(*read_bytes_so_far),
            ChannelIoEvent::WriteShutdown { write_bytes_so_far } => {
                Fact::Shutdown(*write_bytes_so_far)
            }
            ChannelIoEvent::IoError {
                operation,
                error,
                read_bytes_so_far,
                write_bytes_so_far,
            } => {
                let message = match error {
                    AioductError::Io(error) => error.message().to_owned(),
                    _ => String::new(),
                };
                Fact::Error(*operation, message, *read_bytes_so_far, *write_bytes_so_far)
            }
            ChannelIoEvent::Detached {
                reason,
                read_eof,
                write_shutdown,
                read_bytes_so_far,
                write_bytes_so_far,
            } => Fact::Detached(
                *reason,
                *read_eof,
                *write_shutdown,
                *read_bytes_so_far,
                *write_bytes_so_far,
            ),
        };
        self.0.lock().unwrap().push(fact);
    }
}

fn recorder(interest: Interest) -> (Arc<Mutex<Vec<Fact>>>, Arc<dyn BodyObserver>) {
    let facts = Arc::new(Mutex::new(Vec::new()));
    let receiver: Arc<dyn BodyObserver> = Arc::new(Recorder(facts.clone(), interest));
    (facts, receiver)
}

#[test]
fn directional_state_and_bytes_are_independent_and_low_frequency() {
    use crate::io::ReadStatus;
    let (facts, recorder) = recorder(Interest::CHANNEL_LIFECYCLE | Interest::CHANNEL_BYTES);
    let mut channel = Channel::new(recorder);
    channel.read(ReadStatus::Bytes(3));
    channel.written(2); // A partial write only accepts two bytes.
    assert!(facts.lock().unwrap().is_empty());
    channel.shutdown();
    channel.shutdown();
    channel.read(ReadStatus::Bytes(1)); // The other direction remains active.
    channel.read(ReadStatus::Eof);
    channel.read(ReadStatus::Eof);
    drop(channel);
    assert_eq!(
        *facts.lock().unwrap(),
        vec![Fact::Shutdown(Some(2)), Fact::Eof(Some(4))]
    );
}

#[derive(Debug)]
struct Marker(u64);
impl std::fmt::Display for Marker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for Marker {}

#[test]
fn original_io_error_is_borrowed_and_recoverable_without_direction_termination() {
    let (facts, recorder) = recorder(Interest::CHANNEL_LIFECYCLE | Interest::CHANNEL_BYTES);
    let mut channel = Some(Box::new(Channel::new(recorder)));
    let error = std::io::Error::other(Marker(7));
    let pointer = std::ptr::from_ref(error.get_ref().unwrap()) as *const () as usize;
    let returned = io_error::<()>(&channel, ChannelIoOperation::Read, error).unwrap_err();
    assert_eq!(
        std::ptr::from_ref(returned.get_ref().unwrap()) as *const () as usize,
        pointer
    );
    let channel_ref = channel.as_mut().unwrap();
    channel_ref.read(crate::io::ReadStatus::Bytes(2));
    channel_ref.written(3);
    channel_ref.detach(ChannelDetachReason::IntoInner);
    drop(channel);
    assert_eq!(
        *facts.lock().unwrap(),
        vec![
            Fact::Error(ChannelIoOperation::Read, "7".to_owned(), Some(0), Some(0),),
            Fact::Detached(
                ChannelDetachReason::IntoInner,
                false,
                false,
                Some(2),
                Some(3)
            ),
        ]
    );
}

#[cfg(feature = "rustls")]
#[test]
fn wrapped_rustls_channel_io_error_observes_tls_and_preserves_original_allocation() {
    #[derive(Clone)]
    struct TlsRecorder(Arc<Mutex<Vec<Option<crate::tls::TlsError>>>>);

    impl BodyObserver for TlsRecorder {
        fn on_body_end(&self, _: crate::body::BodyEnd) {}

        fn sse_interest(&self) -> Interest {
            Interest::CHANNEL_LIFECYCLE
        }

        fn on_channel_io(&self, event: &ChannelIoEvent<'_>) {
            if let ChannelIoEvent::IoError { error, .. } = event {
                self.0.lock().unwrap().push(error.tls().cloned());
            }
        }
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let receiver: Arc<dyn BodyObserver> = Arc::new(TlsRecorder(seen.clone()));
    let channel = Some(Box::new(Channel::new(receiver)));
    let error = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::AlertReceived(rustls::AlertDescription::BadCertificate),
    );
    let pointer = std::ptr::from_ref(error.get_ref().unwrap()) as *const () as usize;
    let returned = io_error::<()>(&channel, ChannelIoOperation::Read, error).unwrap_err();
    assert_eq!(
        std::ptr::from_ref(returned.get_ref().unwrap()) as *const () as usize,
        pointer
    );
    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert!(matches!(
        recorded[0],
        Some(crate::tls::TlsError::PeerAlert {
            alert_id: Some(42),
            ..
        })
    ));
}

#[test]
fn lifecycle_only_is_uncollected_and_drop_is_not_resource_close() {
    use crate::io::ReadStatus;
    let (facts, recorder) = recorder(Interest::CHANNEL_LIFECYCLE);
    let mut channel = Channel::new(recorder);
    channel.read(ReadStatus::Bytes(2));
    channel.written(1);
    channel.read(ReadStatus::Eof);
    drop(channel);
    assert_eq!(
        *facts.lock().unwrap(),
        vec![
            Fact::Eof(None),
            Fact::Detached(ChannelDetachReason::Dropped, true, false, None, None)
        ]
    );
}

#[test]
fn counters_saturate_without_affecting_direction_state() {
    use crate::io::ReadStatus;
    let (facts, recorder) = recorder(Interest::CHANNEL_BYTES);
    let mut channel = Channel::new(recorder);
    channel.bytes = Some(Box::new((u64::MAX - 1, u64::MAX - 1)));
    channel.read(ReadStatus::Bytes(4));
    channel.written(4);
    channel.read(ReadStatus::Eof);
    channel.shutdown();
    assert_eq!(
        *facts.lock().unwrap(),
        vec![Fact::Eof(Some(u64::MAX)), Fact::Shutdown(Some(u64::MAX))]
    );
}

#[test]
fn handoff_result_and_cancel_are_mutually_exclusive() {
    for result in 0..3 {
        let (facts, recorder) = recorder(Interest::RESPONSE_CHANNEL_HANDOFF);
        let metadata = HandoffMetadata {
            mode: ChannelHandoffMode::Http1Connect,
            protocol: None,
            status: http::StatusCode::OK,
            connection: Some(ConnectionAssociation::allocate()),
        };
        let mut handoff = Handoff::start(recorder.clone(), metadata);
        match result {
            0 => {
                drop(handoff);
                assert_eq!(*facts.lock().unwrap(), vec![Fact::Started, Fact::Cancelled]);
            }
            1 => {
                handoff.failed(&AioductError::Io(crate::error::IoError::new(
                    std::io::ErrorKind::Other,
                    "9",
                )));
                drop(handoff);
                assert_eq!(*facts.lock().unwrap(), vec![Fact::Started, Fact::Failed]);
            }
            _ => {
                assert!(handoff.succeeded().is_none());
                assert!(matches!(
                    facts.lock().unwrap().as_slice(),
                    [
                        Fact::Started,
                        Fact::Succeeded(ChannelHandoffMode::Http1Connect, None, _)
                    ]
                ));
            }
        }
    }
}

#[test]
fn channel_lifecycle_only_does_not_require_handoff_association() {
    let (facts, recorder) = recorder(Interest::CHANNEL_LIFECYCLE);
    let metadata = HandoffMetadata {
        mode: ChannelHandoffMode::Http2Connect,
        protocol: None,
        status: http::StatusCode::OK,
        connection: None,
    };
    let handoff = Handoff::start(recorder.clone(), metadata);
    let channel = handoff.succeeded().expect("channel lifecycle is selected");
    drop(channel);
    assert_eq!(facts.lock().unwrap().len(), 1);
    assert!(matches!(
        facts.lock().unwrap().first(),
        Some(Fact::Detached(
            ChannelDetachReason::Dropped,
            false,
            false,
            None,
            None
        ))
    ));
}

#[test]
fn terminal_callback_panic_does_not_generate_a_second_detach() {
    #[derive(Clone)]
    struct Panicking(Arc<Mutex<usize>>);
    impl BodyObserver for Panicking {
        fn on_body_end(&self, _: crate::body::BodyEnd) {}

        fn sse_interest(&self) -> Interest {
            Interest::CHANNEL_LIFECYCLE
        }

        fn on_channel_io(&self, _: &ChannelIoEvent<'_>) {
            *self.0.lock().unwrap() += 1;
            panic!("exporter panic");
        }
    }
    let calls = Arc::new(Mutex::new(0));
    let receiver: Arc<dyn BodyObserver> = Arc::new(Panicking(calls.clone()));
    let mut channel = Channel::new(receiver);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        channel.detach(ChannelDetachReason::IntoInner)
    }));
    assert!(panic.is_err());
    drop(channel);
    assert_eq!(*calls.lock().unwrap(), 1);
}

#[test]
fn accepted_wire_modes_are_not_inferred_from_status_alone() {
    let headers = http::HeaderMap::new();
    let cases = [
        (
            http::Version::HTTP_11,
            http::StatusCode::SWITCHING_PROTOCOLS,
            http::Method::GET,
            true,
            false,
            Some(ChannelHandoffMode::Http1Upgrade),
        ),
        (
            http::Version::HTTP_11,
            http::StatusCode::OK,
            http::Method::CONNECT,
            false,
            false,
            Some(ChannelHandoffMode::Http1Connect),
        ),
        (
            http::Version::HTTP_2,
            http::StatusCode::OK,
            http::Method::CONNECT,
            false,
            false,
            Some(ChannelHandoffMode::Http2Connect),
        ),
        (
            http::Version::HTTP_2,
            http::StatusCode::OK,
            http::Method::CONNECT,
            false,
            true,
            Some(ChannelHandoffMode::Http2ExtendedConnect),
        ),
        (
            http::Version::HTTP_3,
            http::StatusCode::OK,
            http::Method::CONNECT,
            false,
            false,
            Some(ChannelHandoffMode::Http3Connect),
        ),
        (
            http::Version::HTTP_3,
            http::StatusCode::OK,
            http::Method::CONNECT,
            false,
            true,
            Some(ChannelHandoffMode::Http3ExtendedConnect),
        ),
        (
            http::Version::HTTP_3,
            http::StatusCode::FORBIDDEN,
            http::Method::CONNECT,
            false,
            true,
            None,
        ),
        (
            http::Version::HTTP_11,
            http::StatusCode::SWITCHING_PROTOCOLS,
            http::Method::GET,
            false,
            false,
            None,
        ),
        (
            http::Version::HTTP_2,
            http::StatusCode::FORBIDDEN,
            http::Method::CONNECT,
            false,
            true,
            None,
        ),
        (
            http::Version::HTTP_2,
            http::StatusCode::OK,
            http::Method::GET,
            false,
            false,
            None,
        ),
        (
            http::Version::HTTP_3,
            http::StatusCode::OK,
            http::Method::GET,
            false,
            false,
            None,
        ),
        (
            http::Version::HTTP_3,
            http::StatusCode::SWITCHING_PROTOCOLS,
            http::Method::GET,
            true,
            false,
            None,
        ),
    ];
    for (version, status, method, upgrade_offered, extended, expected) in cases {
        let request = HandoffRequest {
            method,
            upgrade_offered,
            association_requested: true,
            protocol: extended.then(|| crate::http2::Protocol::from_static("websocket")),
        };
        let metadata = HandoffMetadata::selected(
            &request,
            version,
            status,
            &headers,
            ConnectionAssociation::allocate,
        );
        assert_eq!(metadata.as_ref().map(|metadata| metadata.mode), expected);
        if extended && let Some(metadata) = metadata {
            assert_eq!(metadata.info().protocol, Some("websocket"));
        }
    }
    let request = HandoffRequest {
        method: http::Method::CONNECT,
        upgrade_offered: false,
        protocol: None,
        association_requested: false,
    };
    let metadata = HandoffMetadata::selected(
        &request,
        http::Version::HTTP_11,
        http::StatusCode::OK,
        &headers,
        || panic!("channel-only must not allocate a connection identity"),
    )
    .unwrap();
    assert!(metadata.connection.is_none());
}

//= references/rfc/rfc9110.txt#section-7.8
//= type=test
//# A sender of Upgrade MUST also send an "Upgrade" connection option in
//# the Connection header field (Section 7.6.1) to inform intermediaries
//# not to forward this field.
#[test]
fn handoff_request_requires_both_upgrade_and_connection_upgrade() {
    use crate::observer::{
        NoopConnectionObservation, Observer, RequestInfo, RequestObservation,
        RequestObservationHandle,
    };

    #[derive(Clone)]
    struct HandoffObs;
    impl Observer for HandoffObs {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = NoopConnectionObservation;
        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }
        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (Interest::RESPONSE_CHANNEL_HANDOFF, Self)
        }
    }
    impl RequestObservation for HandoffObs {}

    let method = http::Method::GET;
    let uri: http::Uri = "http://localhost/ws".parse().unwrap();
    let handle = RequestObservationHandle::new(
        &HandoffObs,
        RequestInfo {
            method: &method,
            initial_uri: &uri,
        },
        None,
    )
    .unwrap();
    let counter = handle.attempt_counter().unwrap();

    for (connection, upgrade, expected) in [
        (Some("keep-alive, Upgrade"), Some("websocket"), true),
        (None, Some("websocket"), false),
        (Some("keep-alive"), Some("websocket"), false),
        (Some("upgrade"), None, false),
    ] {
        let mut builder = http::Request::builder().uri("/ws");
        if let Some(conn) = connection {
            builder = builder.header(http::header::CONNECTION, conn);
        }
        if let Some(upg) = upgrade {
            builder = builder.header(http::header::UPGRADE, upg);
        }
        let mut req = builder.body(()).unwrap();
        req.extensions_mut().insert(counter.clone());
        let captured = HandoffRequest::capture(&req).unwrap();
        assert_eq!(
            captured.upgrade_offered, expected,
            "connection={connection:?} upgrade={upgrade:?}"
        );
    }
}

#[test]
fn handoff_start_and_succeeded_panics_do_not_emit_spurious_cancel_or_detach() {
    #[derive(Clone)]
    struct PanicReceiver {
        facts: Arc<Mutex<Vec<&'static str>>>,
        panic_on_start: bool,
        panic_on_succeeded: bool,
    }

    impl BodyObserver for PanicReceiver {
        fn on_body_end(&self, _: crate::body::BodyEnd) {}

        fn sse_interest(&self) -> Interest {
            Interest::RESPONSE_CHANNEL_HANDOFF | Interest::CHANNEL_LIFECYCLE
        }

        fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
            match event {
                ResponseChannelHandoffEvent::ChannelHandoffStarted { .. } => {
                    self.facts.lock().unwrap().push("started");
                    if self.panic_on_start {
                        panic!("panic in ChannelHandoffStarted");
                    }
                }
                ResponseChannelHandoffEvent::ResponseChannelHandoff { .. } => {
                    self.facts.lock().unwrap().push("handoff");
                    if self.panic_on_succeeded {
                        panic!("panic in ResponseChannelHandoff");
                    }
                }
                ResponseChannelHandoffEvent::ChannelHandoffCancelled { .. } => {
                    self.facts.lock().unwrap().push("cancelled");
                }
                ResponseChannelHandoffEvent::ChannelHandoffFailed { .. } => {
                    self.facts.lock().unwrap().push("failed");
                }
            }
        }

        fn on_channel_io(&self, _: &ChannelIoEvent<'_>) {
            self.facts.lock().unwrap().push("io");
        }
    }

    let make_meta = || HandoffMetadata {
        mode: ChannelHandoffMode::Http1Upgrade,
        protocol: Some(Protocol::Upgrade(http::HeaderValue::from_static("raw"))),
        status: http::StatusCode::SWITCHING_PROTOCOLS,
        connection: Some(ConnectionAssociation::allocate()),
    };

    // Panic in ChannelHandoffStarted must not emit ChannelHandoffCancelled.
    let facts = Arc::new(Mutex::new(Vec::new()));
    let receiver: Arc<dyn BodyObserver> = Arc::new(PanicReceiver {
        facts: facts.clone(),
        panic_on_start: true,
        panic_on_succeeded: false,
    });
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = Handoff::start(receiver, make_meta());
    }));
    assert!(caught.is_err());
    assert_eq!(*facts.lock().unwrap(), vec!["started"]);

    // Panic in ResponseChannelHandoff must not emit ChannelHandoffCancelled or Detached.
    let facts = Arc::new(Mutex::new(Vec::new()));
    let receiver: Arc<dyn BodyObserver> = Arc::new(PanicReceiver {
        facts: facts.clone(),
        panic_on_start: false,
        panic_on_succeeded: true,
    });
    let handoff = Handoff::start(receiver, make_meta());
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = handoff.succeeded();
    }));
    assert!(caught.is_err());
    assert_eq!(*facts.lock().unwrap(), vec!["started", "handoff"]);
}

#[test]
fn response_upgrade_cancellation_and_failure_ordering_in_both_modes() {
    use crate::observer::{
        NoopConnectionObservation, Observer, RequestFinish, RequestFinishReason, RequestInfo,
        RequestObservation, RequestObservationHandle, ResponseInfo, ResponseSource,
    };
    use crate::runtime::task_group::TaskGroup;
    use crate::upgrade::{LocalH1Handoff, PendingUpgrade};
    use http_body_util::BodyExt;
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Event {
        HandoffStarted,
        HandoffCancelled,
        HandoffFailed,
        HttpFailed,
        HttpAbandoned,
    }

    #[derive(Clone)]
    struct UpgradeObserver(Arc<Mutex<Vec<Event>>>);

    impl Observer for UpgradeObserver {
        type Context = ();
        type Observation = Self;
        type ConnectionObservation = NoopConnectionObservation;

        fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
            (Interest::EMPTY, NoopConnectionObservation)
        }

        fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self) {
            (
                Interest::RESPONSE_CHANNEL_HANDOFF | Interest::REQUEST_FINISH,
                self.clone(),
            )
        }
    }

    impl RequestObservation for UpgradeObserver {
        fn on_request_finish(&self, event: &RequestFinish<'_>) {
            let mapped = match event.reason {
                RequestFinishReason::ConsumerAbandoned => Event::HttpAbandoned,
                RequestFinishReason::Failed { .. } => Event::HttpFailed,
                _ => panic!("unexpected HTTP finish"),
            };
            self.0.lock().unwrap().push(mapped);
        }

        fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
            let mapped = match event {
                ResponseChannelHandoffEvent::ChannelHandoffStarted { .. } => Event::HandoffStarted,
                ResponseChannelHandoffEvent::ChannelHandoffCancelled { .. } => {
                    Event::HandoffCancelled
                }
                ResponseChannelHandoffEvent::ChannelHandoffFailed { .. } => Event::HandoffFailed,
                ResponseChannelHandoffEvent::ResponseChannelHandoff { .. } => {
                    panic!("unexpected handoff success")
                }
            };
            self.0.lock().unwrap().push(mapped);
        }
    }

    let make_send_resp = |observer: &UpgradeObserver, pending: Option<PendingUpgrade>| {
        let body = crate::body::box_send_body(
            http_body_util::Empty::<bytes::Bytes>::new().map_err(|never| match never {}),
        );
        let mut inner = http::Response::builder()
            .status(http::StatusCode::SWITCHING_PROTOCOLS)
            .body(body)
            .unwrap();
        inner.extensions_mut().insert(HandoffMetadata {
            mode: ChannelHandoffMode::Http1Upgrade,
            protocol: Some(Protocol::Upgrade(http::HeaderValue::from_static("raw"))),
            status: http::StatusCode::SWITCHING_PROTOCOLS,
            connection: Some(ConnectionAssociation::allocate()),
        });
        let mut resp = crate::Response::<crate::ResponseBody<crate::mode::SendMode>>::from_boxed(
            inner,
            "http://localhost/".parse().unwrap(),
        );
        resp.pending_upgrade = pending.map(Box::new);
        let method = http::Method::GET;
        let uri = "http://localhost/".parse().unwrap();
        let mut handle = RequestObservationHandle::new(
            observer,
            RequestInfo {
                method: &method,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        handle.observe_headers(ResponseInfo {
            status: http::StatusCode::SWITCHING_PROTOCOLS,
            version: Some(http::Version::HTTP_11),
            source: ResponseSource::Transport,
        });
        handle.attach_to_response(&mut resp, true);
        drop(handle);
        resp
    };

    let make_local_resp = |observer: &UpgradeObserver, pending: Option<PendingUpgrade>| {
        let body: crate::body::BoxBodyLocal =
            Box::pin(http_body_util::Empty::<bytes::Bytes>::new().map_err(|never| match never {}));
        let mut inner = http::Response::builder()
            .status(http::StatusCode::SWITCHING_PROTOCOLS)
            .body(body)
            .unwrap();
        inner.extensions_mut().insert(HandoffMetadata {
            mode: ChannelHandoffMode::Http1Upgrade,
            protocol: Some(Protocol::Upgrade(http::HeaderValue::from_static("raw"))),
            status: http::StatusCode::SWITCHING_PROTOCOLS,
            connection: Some(ConnectionAssociation::allocate()),
        });
        let mut resp = crate::Response::<crate::ResponseBody<crate::mode::LocalMode>>::from_boxed(
            inner,
            "http://localhost/".parse().unwrap(),
        );
        resp.pending_upgrade = pending.map(Box::new);
        let method = http::Method::GET;
        let uri = "http://localhost/".parse().unwrap();
        let mut handle = RequestObservationHandle::new(
            observer,
            RequestInfo {
                method: &method,
                initial_uri: &uri,
            },
            None,
        )
        .unwrap();
        handle.observe_headers(ResponseInfo {
            status: http::StatusCode::SWITCHING_PROTOCOLS,
            version: Some(http::Version::HTTP_11),
            source: ResponseSource::Transport,
        });
        handle.attach_to_response(&mut resp, true);
        drop(handle);
        resp
    };

    let mut cx = Context::from_waker(Waker::noop());

    // 1. Unpolled upgrade future drop: HttpAbandoned only (no Started/Cancelled).
    for is_local in [false, true] {
        let obs = UpgradeObserver(Arc::new(Mutex::new(Vec::new())));
        if is_local {
            let fut = make_local_resp(&obs, None).upgrade();
            drop(fut);
        } else {
            let fut = make_send_resp(&obs, None).upgrade();
            drop(fut);
        }
        assert_eq!(*obs.0.lock().unwrap(), vec![Event::HttpAbandoned]);
    }

    // 2. Polled upgrade future cancelled while waiting: Started -> Cancelled -> HttpAbandoned.
    {
        let obs = UpgradeObserver(Arc::new(Mutex::new(Vec::new())));
        let group = TaskGroup::default();
        let (tx, rx) = futures_channel::oneshot::channel();
        let pending = PendingUpgrade::H1Send(
            crate::upgrade::PendingUpgradeSend::from_parts_for_test(rx, group.close_on_drop()),
        );
        let resp = make_send_resp(&obs, Some(pending));
        {
            let mut fut = pin!(resp.upgrade());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(*obs.0.lock().unwrap(), vec![Event::HandoffStarted]);
        }
        drop(tx);
        assert_eq!(
            *obs.0.lock().unwrap(),
            vec![
                Event::HandoffStarted,
                Event::HandoffCancelled,
                Event::HttpAbandoned,
            ]
        );
    }

    {
        let obs = UpgradeObserver(Arc::new(Mutex::new(Vec::new())));
        let group = TaskGroup::default();
        let handoff = LocalH1Handoff::default();
        handoff.request_started();
        let local_upgrade = handoff.finish_headers(true).unwrap();
        let pending = PendingUpgrade::H1Local(local_upgrade, group.close_on_drop());
        let resp = make_local_resp(&obs, Some(pending));
        {
            let mut fut = pin!(resp.upgrade());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
            assert_eq!(*obs.0.lock().unwrap(), vec![Event::HandoffStarted]);
        }
        assert_eq!(
            *obs.0.lock().unwrap(),
            vec![
                Event::HandoffStarted,
                Event::HandoffCancelled,
                Event::HttpAbandoned,
            ]
        );
    }

    // 3. Upgrade failure ordering: Started -> HttpFailed -> HandoffFailed.
    for is_local in [false, true] {
        let obs = UpgradeObserver(Arc::new(Mutex::new(Vec::new())));
        if is_local {
            let mut fut = pin!(make_local_resp(&obs, None).upgrade());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        } else {
            let mut fut = pin!(make_send_resp(&obs, None).upgrade());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        }
        assert_eq!(
            *obs.0.lock().unwrap(),
            vec![
                Event::HandoffStarted,
                Event::HttpFailed,
                Event::HandoffFailed,
            ]
        );
    }
}

#[test]
fn handoff_events_preserve_body_observer_timing_precision() {
    use crate::observer::TimingPrecision;

    #[derive(Clone)]
    struct PrecisionRecorder {
        precision: TimingPrecision,
        seen: Arc<Mutex<Vec<TimingPrecision>>>,
    }

    impl BodyObserver for PrecisionRecorder {
        fn on_body_end(&self, _: crate::body::BodyEnd) {}

        fn sse_interest(&self) -> Interest {
            Interest::RESPONSE_CHANNEL_HANDOFF
        }

        fn timing_precision(&self) -> TimingPrecision {
            self.precision
        }

        fn on_response_channel_handoff(&self, event: &ResponseChannelHandoffEvent<'_>) {
            let at = match *event {
                ResponseChannelHandoffEvent::ChannelHandoffStarted { at, .. }
                | ResponseChannelHandoffEvent::ResponseChannelHandoff { at, .. }
                | ResponseChannelHandoffEvent::ChannelHandoffFailed { at, .. }
                | ResponseChannelHandoffEvent::ChannelHandoffCancelled { at, .. } => at,
            };
            self.seen.lock().unwrap().push(at.precision());
        }
    }

    for precision in [TimingPrecision::Coarse, TimingPrecision::Precise] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let receiver: Arc<dyn BodyObserver> = Arc::new(PrecisionRecorder {
            precision,
            seen: Arc::clone(&seen),
        });
        let metadata = || HandoffMetadata {
            mode: ChannelHandoffMode::Http1Upgrade,
            protocol: None,
            status: http::StatusCode::SWITCHING_PROTOCOLS,
            connection: Some(ConnectionAssociation::allocate()),
        };

        // Start + Cancelled (drop)
        let handoff = Handoff::start(Arc::clone(&receiver), metadata());
        drop(handoff);

        // Start + Failed
        let mut handoff = Handoff::start(Arc::clone(&receiver), metadata());
        handoff.failed(&AioductError::Timeout);
        drop(handoff);

        // Start + Succeeded
        let handoff = Handoff::start(Arc::clone(&receiver), metadata());
        let _ = handoff.succeeded();

        assert_eq!(*seen.lock().unwrap(), vec![precision; 6]);
    }
}
