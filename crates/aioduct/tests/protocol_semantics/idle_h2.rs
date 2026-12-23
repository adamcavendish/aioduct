use std::io::{self, ErrorKind};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aioduct::body::StreamingBody;
use aioduct::{
    AioductError, ConnectionAssociation, ConnectionObservation, ConnectionObservationEvent,
    HttpProtocolError, Interest, NoopRequestObservation, Observer, RequestInfo, RuntimeCompletion,
    SocketConfig,
};
use bytes::Bytes;
use futures_util::future::{Either, select};
use futures_util::stream;
use http_body::Frame;
use http_body_util::StreamBody;
use hyper::rt::{Read, ReadBufCursor, Write};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

const PING_ACK_PREFIX: [u8; 9] = [0, 0, 8, 6, 1, 0, 0, 0, 0];
const SETTINGS_ACK_PREFIX: [u8; 9] = [0, 0, 0, 4, 1, 0, 0, 0, 0];

// Wrap the runtime's TCP transport so a specific control-frame ACK write fails
// with BrokenPipe while all other frames succeed normally.
struct FailFrameWrite<S> {
    inner: S,
    fail_prefix: Option<[u8; 9]>,
    failed: Option<Arc<AtomicBool>>,
}

impl<S> FailFrameWrite<S> {
    fn ping_ack(inner: S) -> Self {
        Self {
            inner,
            fail_prefix: Some(PING_ACK_PREFIX),
            failed: None,
        }
    }

    fn settings_ack(inner: S, failed: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            fail_prefix: Some(SETTINGS_ACK_PREFIX),
            failed: Some(failed),
        }
    }

    fn passthrough(inner: S) -> Self {
        Self {
            inner,
            fail_prefix: None,
            failed: None,
        }
    }
}

impl<S: SocketConfig> SocketConfig for FailFrameWrite<S> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.inner.set_keepalive(time, interval, retries)
    }
}

impl<S: Read + Unpin> Read for FailFrameWrite<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: Write + Unpin> Write for FailFrameWrite<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(prefix) = self.fail_prefix
            && buf.starts_with(&prefix)
        {
            if let Some(flag) = &self.failed {
                flag.store(true, Ordering::SeqCst);
            }
            return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct CloseObserver(UnboundedSender<Option<AioductError>>);

aioduct_test_support::impl_connection_observer!(CloseObserver);

impl ConnectionObservation for CloseObserver {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        if let ConnectionObservationEvent::Closed { error, .. } = *event {
            let _ = self.0.send(error.cloned());
        }
    }
}

#[derive(Clone, Debug)]
enum LifecycleRecord {
    Established(ConnectionAssociation),
    Eligibility,
    Closed(ConnectionAssociation, Option<AioductError>),
    Failed(AioductError),
}

#[derive(Clone, Default)]
struct LifecycleRecorder(Arc<Mutex<Vec<LifecycleRecord>>>);

impl LifecycleRecorder {
    fn push(&self, record: LifecycleRecord) {
        self.0.lock().unwrap().push(record);
    }

    fn closed_count(&self, id: ConnectionAssociation) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|rec| matches!(rec, LifecycleRecord::Closed(cid, _) if *cid == id))
            .count()
    }

    fn failed_errors(&self) -> Vec<AioductError> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|rec| match rec {
                LifecycleRecord::Failed(err) => Some(err.clone()),
                _ => None,
            })
            .collect()
    }
}

#[derive(Clone)]
struct LifecycleObserver {
    tx: UnboundedSender<LifecycleRecord>,
    recorder: LifecycleRecorder,
}

struct LifecycleConnectionObs {
    tx: UnboundedSender<LifecycleRecord>,
    recorder: LifecycleRecorder,
    association: Mutex<Option<ConnectionAssociation>>,
}

impl LifecycleObserver {
    fn new() -> (Self, LifecycleRecorder, UnboundedReceiver<LifecycleRecord>) {
        let (tx, rx) = unbounded_channel();
        let recorder = LifecycleRecorder::default();
        (
            Self {
                tx,
                recorder: recorder.clone(),
            },
            recorder,
            rx,
        )
    }
}

impl Observer for LifecycleObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = LifecycleConnectionObs;

    fn begin(
        &self,
        _request: RequestInfo<'_>,
        _context: Option<()>,
    ) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (
            Interest::CONNECTION_ESTABLISHMENT | Interest::CONNECTION_LIFECYCLE,
            LifecycleConnectionObs {
                tx: self.tx.clone(),
                recorder: self.recorder.clone(),
                association: Mutex::new(None),
            },
        )
    }
}

impl LifecycleConnectionObs {
    fn push(&self, record: LifecycleRecord) {
        self.recorder.push(record.clone());
        let _ = self.tx.send(record);
    }
}

impl ConnectionObservation for LifecycleConnectionObs {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        match event {
            ConnectionObservationEvent::Established { connection, .. } => {
                *self.association.lock().unwrap() = Some(*connection);
                self.push(LifecycleRecord::Established(*connection));
            }
            ConnectionObservationEvent::PoolEligibilityChanged { .. } => {
                if self.association.lock().unwrap().is_some() {
                    self.push(LifecycleRecord::Eligibility);
                }
            }
            ConnectionObservationEvent::Closed { error, .. } => {
                if let Some(id) = *self.association.lock().unwrap() {
                    self.push(LifecycleRecord::Closed(id, error.cloned()));
                }
            }
            ConnectionObservationEvent::EstablishmentFailed { error, .. } => {
                self.push(LifecycleRecord::Failed((*error).clone()));
            }
            _ => {}
        }
    }
}

fn one_shot_once() -> StreamingBody {
    StreamingBody::new(StreamBody::new(stream::iter([Ok::<_, io::Error>(
        Frame::data(Bytes::from_static(b"once")),
    )])))
}

async fn expect_broken_pipe<R: RuntimeCompletion>(
    mut events: UnboundedReceiver<Option<AioductError>>,
) {
    let deadline = pin!(R::sleep(Duration::from_secs(3)));
    let Either::Left((Some(Some(error)), _)) = select(pin!(events.recv()), deadline).await else {
        panic!("missing Closed event with the idle PING ACK write error");
    };
    let kind = error
        .io()
        .map(|e| e.kind())
        .or_else(|| error.http_protocol().and_then(HttpProtocolError::io_kind));
    assert_eq!(kind, Some(ErrorKind::BrokenPipe), "{error:?}");
}

async fn expect_single_closed<R: RuntimeCompletion>(
    rx: &mut UnboundedReceiver<LifecycleRecord>,
) -> (ConnectionAssociation, Option<AioductError>) {
    let deadline = pin!(R::sleep(Duration::from_secs(3)));
    let mut established = None;
    let mut deadline = deadline;
    loop {
        match select(pin!(rx.recv()), deadline.as_mut()).await {
            Either::Left((Some(LifecycleRecord::Established(id)), _)) => {
                assert!(
                    established.replace(id).is_none(),
                    "duplicate Established event for {id:?}"
                );
            }
            Either::Left((Some(LifecycleRecord::Eligibility), _)) => {}
            Either::Left((Some(LifecycleRecord::Closed(id, err)), _)) => {
                assert_eq!(
                    established,
                    Some(id),
                    "Closed must match the Established connection association"
                );
                return (id, err);
            }
            Either::Left((Some(LifecycleRecord::Failed(err)), _)) => {
                panic!("unexpected EstablishmentFailed: {err:?}");
            }
            Either::Left((None, _)) | Either::Right(_) => {
                panic!("timed out waiting for idle H2 Closed event (established={established:?})");
            }
        }
    }
}

macro_rules! idle_h2_contract {
    ($name:ident, $runtime:ident, $module:ident, $connector:ident, $mode:ident) => {
        mod $name {
            mod core {
                use std::io;
                use std::net::SocketAddr;
                use std::pin::pin;
                use std::sync::Arc;
                use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
                use std::time::Duration;

                use aioduct::runtime::$module::TcpConnector;
                use aioduct::runtime::{
                    RuntimeCompletion, TransportLifetime, $connector, $runtime,
                };
                use aioduct::{AioductError, HttpEngine, HttpProtocolError, NoopObserver, $mode};
                use aioduct_test_server::h2::preface::{
                    IdlePeerClose, ReuseFallback, SettingsFraming, connect_protocol_downgrade_peer,
                    idle_close_peer, idle_ping_peer, settings_ack_failure_reuse_peer,
                };
                use futures_util::future::join;
                use futures_util::poll;
                use http::{StatusCode, Version};
                use tokio::sync::mpsc::unbounded_channel;

                use super::super::super::{
                    CloseObserver, FailFrameWrite, LifecycleObserver, expect_broken_pipe,
                    expect_single_closed, one_shot_once,
                };

                #[derive(Clone, Default)]
                struct Connector;

                impl $connector for Connector {
                    type Stream = FailFrameWrite<<TcpConnector as $connector>::Stream>;

                    async fn connect(
                        &self,
                        addr: SocketAddr,
                        lifetime: TransportLifetime,
                    ) -> io::Result<Self::Stream> {
                        TcpConnector
                            .connect(addr, lifetime)
                            .await
                            .map(FailFrameWrite::ping_ack)
                    }
                }

                #[derive(Clone)]
                struct AckFailConnector {
                    dial_delay: Duration,
                    dials: Arc<AtomicUsize>,
                    ack_failed: Arc<AtomicBool>,
                }

                impl AckFailConnector {
                    fn new(dial_delay: Duration) -> Self {
                        Self {
                            dial_delay,
                            dials: Arc::new(AtomicUsize::new(0)),
                            ack_failed: Arc::new(AtomicBool::new(false)),
                        }
                    }

                    fn ack_failed(&self) -> bool {
                        self.ack_failed.load(Ordering::SeqCst)
                    }
                }

                impl $connector for AckFailConnector {
                    type Stream = FailFrameWrite<<TcpConnector as $connector>::Stream>;

                    async fn connect(
                        &self,
                        addr: SocketAddr,
                        lifetime: TransportLifetime,
                    ) -> io::Result<Self::Stream> {
                        let attempt = self.dials.fetch_add(1, Ordering::SeqCst);
                        if !self.dial_delay.is_zero() {
                            $runtime::sleep(self.dial_delay).await;
                        }
                        let stream = TcpConnector.connect(addr, lifetime).await?;
                        Ok(if attempt == 0 {
                            FailFrameWrite::settings_ack(stream, Arc::clone(&self.ack_failed))
                        } else {
                            FailFrameWrite::passthrough(stream)
                        })
                    }
                }

                #[test]
                fn idle_h2_failed_ping_ack_reports_broken_pipe() {
                    let (addr, gate, peer) = idle_ping_peer();
                    $runtime::block_on(async {
                        let (tx, events) = unbounded_channel();
                        let client =
                            HttpEngine::<$runtime, Connector, NoopObserver, $mode>::builder()
                                .observer(CloseObserver(tx))
                                .timeout(Duration::from_secs(3))
                                .build()
                                .unwrap();
                        let response = client
                            .get(&format!("http://{addr}/"))
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send()
                            .await
                            .unwrap();
                        assert_eq!(response.status(), StatusCode::OK);
                        assert!(response.bytes().await.unwrap().is_empty());
                        gate.ready.await.unwrap();
                        gate.release.send(()).unwrap();
                        expect_broken_pipe::<$runtime>(events).await;
                    })
                    .unwrap();
                    peer.join().unwrap();
                }

                #[test]
                fn idle_h2_peer_fin_and_rst_emit_single_real_closed() {
                    for mode in [IdlePeerClose::Fin, IdlePeerClose::Rst] {
                        for iter in 0..3 {
                            let (addr, gate, peer) = idle_close_peer(mode);
                            $runtime::block_on(async {
                                let (observer, recorder, mut rx) = LifecycleObserver::new();
                                let client =
                                    HttpEngine::<$runtime, TcpConnector, NoopObserver, $mode>::builder()
                                        .observer(observer)
                                        .timeout(Duration::from_secs(3))
                                        .build()
                                        .unwrap();
                                let response = client
                                    .get(&format!("http://{addr}/"))
                                    .unwrap()
                                    .h2c_prior_knowledge()
                                    .send()
                                    .await
                                    .unwrap();
                                assert_eq!(response.status(), StatusCode::OK);
                                assert!(response.bytes().await.unwrap().is_empty());
                                gate.ready.await.unwrap();
                                gate.release.send(()).unwrap();
                                let (id, closed_err) = expect_single_closed::<$runtime>(&mut rx).await;
                                if mode == IdlePeerClose::Rst {
                                    assert!(
                                        closed_err.is_some(),
                                        "iter {iter} RST must report real transport error"
                                    );
                                }
                                drop(client);
                                assert_eq!(
                                    recorder.closed_count(id),
                                    1,
                                    "mode={mode:?} iter={iter} must emit exactly 1 Closed"
                                );
                            })
                            .unwrap();
                            peer.join().unwrap();
                        }
                    }
                }

                #[test]
                fn adaptive_h2c_settings_ack_broken_pipe_keeps_connection_deadline_and_zero_retries() {
                    // Tight deadline (400 ms with 360 ms dial delay on conn #2 and 120 ms wait
                    // before SETTINGS): 280 ms pre-ACK headroom ensures SETTINGS ACK fails with
                    // BrokenPipe first, then reacquire redial exceeds the remaining ~280 ms and
                    // fails with ConnectTimeout, 0 stale retries, 0 uploads.
                    let (addr, gate, uploads, peer) =
                        settings_ack_failure_reuse_peer(ReuseFallback::NoReplacement);
                    let url = format!("http://{addr}/upload");
                    $runtime::block_on(async {
                        let connector = AckFailConnector::new(Duration::from_millis(360));
                        let client = HttpEngine::<$runtime, AckFailConnector, NoopObserver, $mode>::builder_with_connector(
                            connector.clone(),
                        )
                        .timeout(Duration::from_secs(3))
                        .build()
                        .unwrap();
                        let prior = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .connect_timeout(Duration::from_secs(2))
                            .send();
                        let adaptive = async {
                            gate.ready.await.unwrap();
                            let mut post = pin!(
                                client
                                    .post(&url)
                                    .unwrap()
                                    .adaptive_h2c(true)
                                    .connect_timeout(Duration::from_millis(400))
                                    .body_stream(one_shot_once())
                                    .send()
                            );
                            assert!(poll!(&mut post).is_pending());
                            assert_eq!(client.pool_stats().checkout_hits, 1);
                            $runtime::sleep(Duration::from_millis(120)).await;
                            gate.release.send(()).unwrap();
                            post.await
                        };
                        let (prior_res, adaptive_res) = join(prior, adaptive).await;
                        assert!(prior_res.is_err());
                        assert!(
                            connector.ack_failed(),
                            "tight deadline test must exercise SETTINGS ACK BrokenPipe"
                        );
                        let err = adaptive_res.err().expect("tight deadline must time out");
                        assert_eq!(err.inner(), Some(&AioductError::ConnectTimeout), "{err:?}");
                        assert_eq!(client.pool_stats().stale_reuse_retries, 0);
                    })
                    .unwrap();
                    peer.join().unwrap();
                    assert_eq!(uploads.count(), 0);

                    // Loose deadline: succeeds with 200 OK, 0 stale retries, exact 1 upload.
                    let (addr, gate, uploads, peer) =
                        settings_ack_failure_reuse_peer(ReuseFallback::ExpectReplacement);
                    let url = format!("http://{addr}/upload");
                    $runtime::block_on(async {
                        let connector = AckFailConnector::new(Duration::ZERO);
                        let client = HttpEngine::<$runtime, AckFailConnector, NoopObserver, $mode>::builder_with_connector(
                            connector.clone(),
                        )
                        .connect_timeout(Duration::from_secs(2))
                        .timeout(Duration::from_secs(3))
                        .build()
                        .unwrap();
                        let prior = client
                            .get(&url)
                            .unwrap()
                            .h2c_prior_knowledge()
                            .send();
                        let adaptive = async {
                            gate.ready.await.unwrap();
                            let mut post = pin!(
                                client
                                    .post(&url)
                                    .unwrap()
                                    .adaptive_h2c(true)
                                    .body_stream(one_shot_once())
                                    .send()
                            );
                            assert!(poll!(&mut post).is_pending());
                            assert_eq!(client.pool_stats().checkout_hits, 1);
                            gate.release.send(()).unwrap();
                            post.await.unwrap()
                        };
                        let (prior_res, response) = join(prior, adaptive).await;
                        assert!(prior_res.is_err());
                        assert!(connector.ack_failed());
                        assert_eq!(response.version(), Version::HTTP_2);
                        assert_eq!(response.status(), StatusCode::OK);
                        assert_eq!(client.pool_stats().stale_reuse_retries, 0);
                    })
                    .unwrap();
                    peer.join().unwrap();
                    assert_eq!(uploads.count(), 1);
                }

                #[test]
                fn adaptive_h2c_connect_protocol_downgrade_falls_back_cleanly_in_one_or_two_frames()
                {
                    for framing in [SettingsFraming::SingleFrame, SettingsFraming::TwoFrames] {
                        let (addr, peer) = connect_protocol_downgrade_peer(framing);
                        let url = format!("http://{addr}/fallback");
                        $runtime::block_on(async {
                            let (observer, recorder, _rx) = LifecycleObserver::new();
                            let client =
                                HttpEngine::<$runtime, TcpConnector, NoopObserver, $mode>::builder()
                                    .observer(observer)
                                    .timeout(Duration::from_secs(3))
                                    .build()
                                    .unwrap();
                            let response = client
                                .post(&url)
                                .unwrap()
                                .adaptive_h2c(true)
                                .body_stream(one_shot_once())
                                .send()
                                .await
                                .unwrap();
                            assert_eq!(response.version(), Version::HTTP_11);
                            assert_eq!(response.status(), StatusCode::OK);
                            let body = response.text().await.unwrap();
                            assert!(body.ends_with("body=once"), "{body}");
                            let failed_errors = recorder.failed_errors();
                            assert_eq!(failed_errors.len(), 1, "framing={framing:?}");
                            assert!(
                                matches!(
                                    failed_errors[0].http_protocol(),
                                    Some(HttpProtocolError::Http2Protocol {
                                        reason_code: Some(HttpProtocolError::H2_PROTOCOL_ERROR),
                                        ..
                                    })
                                ),
                                "framing={framing:?}: expected PROTOCOL_ERROR code 1, got {:?}",
                                failed_errors[0]
                            );
                        })
                        .unwrap();
                        peer.join().unwrap();
                    }
                }
            }
        }
    };
}

mod contract {
    #[cfg(feature = "tokio")]
    idle_h2_contract!(tokio, TokioRuntime, tokio_rt, ConnectorSend, SendMode);
    #[cfg(feature = "smol")]
    idle_h2_contract!(smol, SmolRuntime, smol_rt, ConnectorSend, SendMode);
    #[cfg(feature = "compio")]
    idle_h2_contract!(compio, CompioRuntime, compio_rt, ConnectorLocal, LocalMode);
}
