//! Deterministic virtual-clock unit tests for DNS persistent and multiplexed
//! connection pooling (`sync`, `framed`, `doh`, and `pool/mod`).
//!
//! Uses pure in-memory [`MemoryDuplex`] streams driven by [`FakeRuntime`] and
//! [`FakeLocalRuntime`] so idle timeouts, TXID collision deferral, out-of-order
//! pipelining, cancellation tainting, HTTP/2 GOAWAY/REFUSED_STREAM, and LRU
//! bucket eviction run deterministically in 0 ms wall time (including under
//! Miri).

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;

use super::framed::{FramedSendOutcome, new_framed_mux};
use super::sync::{
    DialLeaderGuard, DialOutcome, DialSlot, ShutdownSignal, ShutdownSubscription, reply_channel,
};
use super::{
    ConnReuse, DnsConnPool, DnsPoolConfig, FramedMuxSpawner, FramedServerKey, IdlePoolBucket,
    RetryDisposition, RuntimeBucket, execute_pooled_framed,
};
#[cfg(feature = "doh")]
use super::{H2ConnAction, PooledH2Handle, doh::DohSendOutcome};
use crate::core::time::MonoTime;
use crate::dns::DnsError;
use crate::dns::driver::transport::{DnsTransport, FramedDnsQuery};
use crate::dns::proto::pool::IdlePoolLimits;
#[cfg(feature = "doh")]
use crate::dns::proto::pool::{DialWaitPolicy, DohAcquireDecision, DohAcquirePolicy, IdleH1Policy};
use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime, FakeSleep};
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

// ── In-memory bidirectional stream implementing hyper::rt::{Read, Write} ────

struct PipeSide {
    buf: VecDeque<u8>,
    closed: bool,
    read_error: Option<io::ErrorKind>,
    write_error: Option<io::ErrorKind>,
    write_zero_once: bool,
    read_interrupted_once: bool,
    write_interrupted_once: bool,
    write_pending_once: bool,
    flush_pending_once: bool,
    flush_interrupted_once: bool,
    flush_error: Option<io::ErrorKind>,
    max_read_chunk: usize,
    max_write_chunk: usize,
    read_waker: Option<Waker>,
}

impl PipeSide {
    fn new() -> Self {
        Self {
            buf: VecDeque::new(),
            closed: false,
            read_error: None,
            write_error: None,
            write_zero_once: false,
            read_interrupted_once: false,
            write_interrupted_once: false,
            write_pending_once: false,
            flush_pending_once: false,
            flush_interrupted_once: false,
            flush_error: None,
            max_read_chunk: usize::MAX,
            max_write_chunk: usize::MAX,
            read_waker: None,
        }
    }
}

struct DuplexInner {
    c2s: Mutex<PipeSide>,
    s2c: Mutex<PipeSide>,
}

/// Pure-Rust in-memory bidirectional byte stream implementing
/// `hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static`.
#[derive(Clone)]
struct MemoryDuplex {
    inner: Arc<DuplexInner>,
    is_client: bool,
}

impl MemoryDuplex {
    fn pair() -> (Self, Self) {
        let inner = Arc::new(DuplexInner {
            c2s: Mutex::new(PipeSide::new()),
            s2c: Mutex::new(PipeSide::new()),
        });
        (
            Self {
                inner: Arc::clone(&inner),
                is_client: true,
            },
            Self {
                inner,
                is_client: false,
            },
        )
    }

    fn rx(&self) -> &Mutex<PipeSide> {
        if self.is_client {
            &self.inner.s2c
        } else {
            &self.inner.c2s
        }
    }

    fn tx(&self) -> &Mutex<PipeSide> {
        if self.is_client {
            &self.inner.c2s
        } else {
            &self.inner.s2c
        }
    }

    fn push_from_peer(&self, bytes: &[u8]) {
        let waker = {
            let mut pipe = self.tx().lock();
            pipe.buf.extend(bytes);
            pipe.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn close_from_peer(&self) {
        let waker = {
            let mut pipe = self.tx().lock();
            pipe.closed = true;
            pipe.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn inject_read_error(&self, kind: io::ErrorKind) {
        let waker = {
            let mut pipe = self.tx().lock();
            pipe.read_error = Some(kind);
            pipe.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn inject_write_error(&self, kind: io::ErrorKind) {
        self.tx().lock().write_error = Some(kind);
    }

    fn inject_write_zero_once(&self) {
        self.tx().lock().write_zero_once = true;
    }

    fn inject_interrupted_once(&self) {
        self.rx().lock().read_interrupted_once = true;
        self.tx().lock().write_interrupted_once = true;
        self.tx().lock().flush_interrupted_once = true;
    }

    fn inject_write_and_flush_pending_once(&self) {
        self.tx().lock().write_pending_once = true;
        self.tx().lock().flush_pending_once = true;
    }

    fn inject_flush_error(&self, kind: io::ErrorKind) {
        self.tx().lock().flush_error = Some(kind);
    }

    fn set_chunk_limits(&self, max_read: usize, max_write: usize) {
        self.rx().lock().max_read_chunk = max_read.max(1);
        self.tx().lock().max_write_chunk = max_write.max(1);
    }

    fn take_written_bytes(&self) -> Vec<u8> {
        let mut pipe = self.rx().lock();
        pipe.buf.drain(..).collect()
    }
}

async fn poll_once<F: Future>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
}

impl hyper::rt::Read for MemoryDuplex {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut pipe = self.rx().lock();
        if pipe.read_interrupted_once {
            pipe.read_interrupted_once = false;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "injected EINTR read",
            )));
        }
        if let Some(kind) = pipe.read_error.take() {
            return Poll::Ready(Err(io::Error::new(kind, "injected read error")));
        }
        if !pipe.buf.is_empty() {
            let max = buf.remaining().min(pipe.buf.len()).min(pipe.max_read_chunk);
            let mut tmp = vec![0u8; max];
            for slot in &mut tmp {
                if let Some(b) = pipe.buf.pop_front() {
                    *slot = b;
                }
            }
            buf.put_slice(&tmp);
            return Poll::Ready(Ok(()));
        }
        if pipe.closed {
            return Poll::Ready(Ok(()));
        }
        pipe.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl hyper::rt::Write for MemoryDuplex {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let waker = {
            let mut pipe = self.tx().lock();
            if pipe.write_pending_once {
                pipe.write_pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if pipe.write_interrupted_once {
                pipe.write_interrupted_once = false;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "injected EINTR write",
                )));
            }
            if pipe.write_zero_once {
                pipe.write_zero_once = false;
                return Poll::Ready(Ok(0));
            }
            if let Some(kind) = pipe.write_error {
                return Poll::Ready(Err(io::Error::new(kind, "injected write error")));
            }
            if pipe.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "peer closed write pipe",
                )));
            }
            let n = buf.len().min(pipe.max_write_chunk);
            pipe.buf.extend(&buf[..n]);
            let waker = pipe.read_waker.take();
            (n, waker)
        };
        if let Some(w) = waker.1 {
            w.wake();
        }
        Poll::Ready(Ok(waker.0))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut pipe = self.tx().lock();
        if pipe.flush_pending_once {
            pipe.flush_pending_once = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if pipe.flush_interrupted_once {
            pipe.flush_interrupted_once = false;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "injected EINTR flush",
            )));
        }
        if let Some(kind) = pipe.flush_error.take() {
            return Poll::Ready(Err(io::Error::new(kind, "injected flush error")));
        }
        if let Some(kind) = pipe.write_error {
            return Poll::Ready(Err(io::Error::new(kind, "injected flush error")));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let waker = {
            let mut pipe = self.tx().lock();
            pipe.closed = true;
            pipe.read_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

// ── FakeDnsTransport backed by FakeRuntime virtual clock ─────────────────────

struct FakeDnsTransport;

impl DnsTransport for FakeDnsTransport {
    type Sleep = FakeSleep;
    type UdpSocket = ();
    type TcpStream = MemoryDuplex;

    fn now() -> MonoTime {
        FakeRuntime::now()
    }

    fn system_time() -> SystemTime {
        FakeRuntime::system_time()
    }

    fn sleep_until(deadline: MonoTime) -> Self::Sleep {
        FakeRuntime::sleep_until(deadline)
    }

    async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unused in pool tests",
        ))
    }

    async fn udp_send(_sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        (
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unused in pool tests",
            )),
            packet,
        )
    }

    async fn udp_recv(_sock: &Self::UdpSocket, buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        (
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unused in pool tests",
            )),
            buf,
        )
    }

    async fn tcp_exchange(
        _server: SocketAddr,
        _query: FramedDnsQuery,
    ) -> Result<Vec<u8>, DnsError> {
        Err(DnsError::UnsupportedTransport)
    }

    async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unused in pool tests",
        ))
    }
}

struct FakeSendSpawner;

impl FramedMuxSpawner<MemoryDuplex, MemoryDuplex, FakeDnsTransport> for FakeSendSpawner {
    type Bucket = Arc<Mutex<RuntimeBucket<MemoryDuplex>>>;

    fn install_and_spawn(
        &mut self,
        stream: MemoryDuplex,
        bucket: &Self::Bucket,
        spec: super::FramedInstallSpec<'_>,
    ) -> (super::framed::FramedMuxHandle, super::PoolInstall) {
        let evict_bucket = Arc::clone(bucket);
        let evict_key = spec.key.clone();
        let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            stream,
            spec.idle_timeout,
            spec.config.max_in_flight_per_conn,
            spec.shutdown,
            move |conn_id| super::evict_framed_id(&evict_bucket, &evict_key, conn_id),
        );
        let install = super::install_framed_handle(
            bucket,
            spec.key,
            handle.clone(),
            spec.expected_generation,
            spec.config,
        );
        FakeRuntime::spawn_send(driver.run());
        (handle, install)
    }
}

struct FakeLocalSpawner;

impl FramedMuxSpawner<MemoryDuplex, MemoryDuplex, FakeDnsTransport> for FakeLocalSpawner {
    type Bucket = Rc<RefCell<RuntimeBucket<MemoryDuplex>>>;

    fn install_and_spawn(
        &mut self,
        stream: MemoryDuplex,
        bucket: &Self::Bucket,
        spec: super::FramedInstallSpec<'_>,
    ) -> (super::framed::FramedMuxHandle, super::PoolInstall) {
        let evict_bucket = Rc::clone(bucket);
        let evict_key = spec.key.clone();
        let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            stream,
            spec.idle_timeout,
            spec.config.max_in_flight_per_conn,
            spec.shutdown,
            move |conn_id| super::evict_framed_id(&evict_bucket, &evict_key, conn_id),
        );
        let install = super::install_framed_handle(
            bucket,
            spec.key,
            handle.clone(),
            spec.expected_generation,
            spec.config,
        );
        FakeLocalRuntime::spawn_local(driver.run());
        (handle, install)
    }
}

/// Build a valid 12-byte DNS query packet carrying `txid` and `tag`.
fn make_query_packet(txid: u16, tag: u8) -> Vec<u8> {
    let mut pkt = vec![0u8; 12];
    pkt[0..2].copy_from_slice(&txid.to_be_bytes());
    pkt[2] = 0x01; // RD
    pkt[11] = tag;
    pkt
}

/// Wrap a raw DNS packet in a 2-byte RFC 1035 §4.2.2 TCP length prefix.
fn frame_packet(pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + pkt.len());
    out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    out.extend_from_slice(pkt);
    out
}

/// Extract all complete 2-byte length-prefixed frames from a byte buffer.
fn decode_all_frames(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    while buf.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
        if buf.len() < 2 + len {
            break;
        }
        frames.push(buf[2..2 + len].to_vec());
        buf.drain(..2 + len);
    }
    frames
}

fn server_key(port: u16) -> FramedServerKey {
    FramedServerKey {
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
        tls_server_name: None,
    }
}

fn expect_framed_reply(outcome: FramedSendOutcome) -> Vec<u8> {
    match outcome {
        FramedSendOutcome::Reply(pkt) => pkt,
        FramedSendOutcome::Failed { error, retry } => {
            panic!("expected FramedSendOutcome::Reply, got Failed({error:?}, {retry:?})")
        }
    }
}

fn expect_framed_failed(outcome: FramedSendOutcome) -> (DnsError, RetryDisposition) {
    match outcome {
        FramedSendOutcome::Failed { error, retry } => (error, retry),
        FramedSendOutcome::Reply(pkt) => {
            panic!(
                "expected FramedSendOutcome::Failed, got Reply({} bytes)",
                pkt.len()
            )
        }
    }
}

#[cfg(feature = "doh")]
fn expect_doh_reply<T>(outcome: DohSendOutcome<T>) -> T {
    match outcome {
        DohSendOutcome::Reply(val) => val,
        DohSendOutcome::Failed {
            error,
            retry,
            h2_conn,
        } => {
            panic!("expected DohSendOutcome::Reply, got Failed({error:?}, {retry:?}, {h2_conn:?})")
        }
    }
}

#[cfg(feature = "doh")]
fn expect_doh_failed<T>(outcome: DohSendOutcome<T>) -> (DnsError, RetryDisposition, H2ConnAction) {
    match outcome {
        DohSendOutcome::Failed {
            error,
            retry,
            h2_conn,
        } => (error, retry, h2_conn),
        DohSendOutcome::Reply(_) => panic!("expected DohSendOutcome::Failed, got Reply"),
    }
}

// ── 1. Synchronization primitives (ShutdownSignal, DialSlot, ReplyChannel) ───

#[test]
fn sync_primitives_cover_shutdown_dial_slot_and_reply_channel() {
    FakeRuntime::enter(|rt| {
        // 1a. ShutdownSignal: wait before trigger, wait after trigger, early drop.
        let sig = Arc::new(ShutdownSignal::new());
        assert!(!sig.is_triggered());
        let sub_live = ShutdownSubscription::new(Arc::clone(&sig));
        let sub_dropped = ShutdownSubscription::new(Arc::clone(&sig));
        let woken = Arc::new(AtomicBool::new(false));
        let woken_bg = Arc::clone(&woken);
        FakeRuntime::spawn_send(async move {
            std::future::poll_fn(|cx| {
                if sub_live.poll_triggered(cx) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            woken_bg.store(true, Ordering::SeqCst);
        });
        let dropped_slot = Arc::new(Mutex::new(Some(sub_dropped)));
        let dropped_slot_bg = Arc::clone(&dropped_slot);
        FakeRuntime::spawn_send(async move {
            let sub = dropped_slot_bg.lock().take().unwrap();
            let mut fut = std::pin::pin!(std::future::poll_fn(|cx| {
                if sub.poll_triggered(cx) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }));
            // Poll once to register waiter, then drop early.
            let _ = poll_once(fut.as_mut()).await;
        });
        rt.run_until_stalled();
        assert!(!woken.load(Ordering::SeqCst));
        sig.trigger();
        assert!(sig.is_triggered());
        rt.run_until_stalled();
        assert!(woken.load(Ordering::SeqCst));
        // Second trigger is an idempotent no-op.
        sig.trigger();
        // Subscribing after trigger returns Ready immediately.
        let sub_after = ShutdownSubscription::new(Arc::clone(&sig));
        rt.block_on(std::future::poll_fn(|cx| {
            assert!(sub_after.poll_triggered(cx));
            Poll::Ready(())
        }));

        // 1b. DialSlot: coalesced Ready, broadcast Failed, leader drop -> LeaderCanceled,
        //     and early follower drop cleanup.
        let cleared = Arc::new(AtomicUsize::new(0));
        let slot1 = Arc::new(DialSlot::new());
        let cleared_bg = Arc::clone(&cleared);
        let guard1 = DialLeaderGuard::new(Arc::clone(&slot1), move |_| {
            cleared_bg.fetch_add(1, Ordering::SeqCst);
        });
        let f1 = slot1.wait();
        let f2 = slot1.wait();
        let early_waiter = slot1.wait();
        let outcomes = Arc::new(Mutex::new(Vec::new()));
        let outcomes_1 = Arc::clone(&outcomes);
        let outcomes_2 = Arc::clone(&outcomes);
        FakeRuntime::spawn_send(async move {
            let outcome = f1.await;
            outcomes_1.lock().push(outcome);
        });
        FakeRuntime::spawn_send(async move {
            let outcome = f2.await;
            outcomes_2.lock().push(outcome);
        });
        FakeRuntime::spawn_send(async move {
            let mut fut = std::pin::pin!(early_waiter);
            let _ = poll_once(fut.as_mut()).await;
        });
        rt.run_until_stalled();
        guard1.complete(DialOutcome::Ready);
        rt.run_until_stalled();
        assert_eq!(cleared.load(Ordering::SeqCst), 1);
        let collected = outcomes.lock().clone();
        assert_eq!(collected.len(), 2);
        assert!(collected.iter().all(|o| matches!(o, DialOutcome::Ready)));

        // Leader dropped without calling `complete` clears bucket and wakes with LeaderCanceled.
        let slot2 = Arc::new(DialSlot::new());
        let cleared2 = Arc::new(AtomicBool::new(false));
        let cleared2_bg = Arc::clone(&cleared2);
        let guard2 = DialLeaderGuard::new(Arc::clone(&slot2), move |_| {
            cleared2_bg.store(true, Ordering::SeqCst);
        });
        let waiter2 = slot2.wait();
        let got_canceled = Arc::new(AtomicBool::new(false));
        let got_canceled_bg = Arc::clone(&got_canceled);
        FakeRuntime::spawn_send(async move {
            assert!(matches!(waiter2.await, DialOutcome::LeaderCanceled));
            got_canceled_bg.store(true, Ordering::SeqCst);
        });
        rt.run_until_stalled();
        drop(guard2);
        rt.run_until_stalled();
        assert!(cleared2.load(Ordering::SeqCst));
        assert!(got_canceled.load(Ordering::SeqCst));

        // DialOutcome::Failed broadcast.
        let slot3 = Arc::new(DialSlot::new());
        let guard3 = DialLeaderGuard::new(Arc::clone(&slot3), |_| {});
        let waiter3 = slot3.wait();
        guard3.complete(DialOutcome::Failed(DnsError::Connect {
            kind: io::ErrorKind::ConnectionRefused,
            os_code: None,
            message: "refused".to_owned(),
        }));
        let failed = rt.block_on(waiter3);
        assert!(matches!(
            failed,
            DialOutcome::Failed(DnsError::Connect { .. })
        ));

        // 1c. ReplySender / ReplyReceiver: send before/after poll, sender drop, receiver cancel.
        let (tx, rx) = reply_channel(|| {});
        assert!(!tx.is_canceled());
        tx.send(42u32);
        assert_eq!(rt.block_on(rx), Some(42));

        let (tx_drop, rx_drop) = reply_channel::<u32, _>(|| {});
        let drop_res = Arc::new(Mutex::new(None));
        let drop_res_bg = Arc::clone(&drop_res);
        FakeRuntime::spawn_send(async move {
            *drop_res_bg.lock() = Some(rx_drop.await);
        });
        rt.run_until_stalled();
        drop(tx_drop);
        rt.run_until_stalled();
        assert_eq!(*drop_res.lock(), Some(None));

        let canceled_hook = Arc::new(AtomicBool::new(false));
        let hook_bg = Arc::clone(&canceled_hook);
        let (tx_cancel, rx_cancel) = reply_channel::<u32, _>(move || {
            hook_bg.store(true, Ordering::SeqCst);
        });
        drop(rx_cancel);
        assert!(tx_cancel.is_canceled());
        assert!(canceled_hook.load(Ordering::SeqCst));
        tx_cancel.send(99);
    });
}

// ── 2. FramedMux pipelining, out-of-order demux, TXID collision & backpressure ─

#[test]
fn framed_mux_pipelining_out_of_order_txid_collision_and_backpressure() {
    FakeRuntime::enter(|rt| {
        let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
        let shutdown = Arc::new(ShutdownSignal::new());
        let config = DnsPoolConfig {
            max_in_flight_per_conn: 2,
            ..DnsPoolConfig::default()
        };
        let key = server_key(5301);

        let dials = Arc::new(AtomicUsize::new(0));
        let server_side = Arc::new(Mutex::new(None::<MemoryDuplex>));
        let dial_server = Arc::clone(&server_side);
        let dial_count = Arc::clone(&dials);

        // Submit 4 concurrent queries:
        // - Q1 (TXID 0x1111, tag 1)
        // - Q2 (TXID 0x2222, tag 2)
        // - Q3 (TXID 0x1111, tag 3) -> COLLIDES with Q1 (RFC 7766 §6.2.1!)
        // - Q4 (TXID 0x3333, tag 4) -> deferred by max_in_flight = 2 backpressure!
        let queries = [
            make_query_packet(0x1111, 1),
            make_query_packet(0x2222, 2),
            make_query_packet(0x1111, 3),
            make_query_packet(0x3333, 4),
        ];
        type IndexedReply = (usize, Result<Vec<u8>, DnsError>);
        let results: Arc<Mutex<Vec<IndexedReply>>> = Arc::new(Mutex::new(Vec::new()));

        for (idx, pkt) in queries.into_iter().enumerate() {
            let bucket = Arc::clone(&bucket);
            let shutdown = Arc::clone(&shutdown);
            let key = key.clone();
            let dial_server = Arc::clone(&dial_server);
            let dial_count = Arc::clone(&dial_count);
            let results = Arc::clone(&results);
            FakeRuntime::spawn_send(async move {
                let query = FramedDnsQuery::encode(&pkt).unwrap();
                let res =
                    execute_pooled_framed::<MemoryDuplex, MemoryDuplex, FakeDnsTransport, _, _, _>(
                        &bucket,
                        key,
                        query,
                        Duration::from_secs(10),
                        config,
                        &shutdown,
                        || {
                            let dial_server = Arc::clone(&dial_server);
                            let dial_count = Arc::clone(&dial_count);
                            async move {
                                dial_count.fetch_add(1, Ordering::SeqCst);
                                let (client, server) = MemoryDuplex::pair();
                                client.inject_interrupted_once();
                                client.set_chunk_limits(5, 5);
                                *dial_server.lock() = Some(server);
                                Ok(client)
                            }
                        },
                        FakeSendSpawner,
                    )
                    .await;
                results.lock().push((idx, res));
            });
        }

        rt.run_until_stalled();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "all 4 concurrent callers must coalesce onto 1 dial"
        );

        let srv = server_side.lock().clone().expect("server accepted dial");
        let mut wire_buf = srv.take_written_bytes();
        let batch1 = decode_all_frames(&mut wire_buf);
        //= references/rfc/rfc7766.txt#section-6.2.1
        //= type=test
        //# When sending multiple queries over a TCP connection, clients MUST NOT
        //# reuse the DNS Message ID of an in-flight query on that connection in
        //# order to avoid Message ID collisions.  This is especially important
        //# if the server could be performing out-of-order processing (see
        //# Section 7).
        //= references/rfc/rfc7766.txt#section-6.2.1.1
        //= type=test
        //# In order to achieve performance on par with UDP, DNS clients SHOULD
        //# pipeline their queries.  When a DNS client sends multiple queries to
        //# a server, it SHOULD NOT wait for an outstanding reply before sending
        //# the next query.
        //= references/rfc/rfc7766.txt#section-6.2.2
        //= type=test
        //# To mitigate the risk of unintentional server overload, DNS clients
        //# MUST take care to minimize the number of concurrent TCP connections
        //# made to any individual server.  It is RECOMMENDED that for any given
        //# client/server interaction there SHOULD be no more than one connection
        //# for regular queries, one for zone transfers, and one for each
        //# protocol that is being used on top of TCP (for example, if the
        //# resolver was using TLS).
        //= references/rfc/rfc7766.txt#section-7
        //= type=test
        //# Since pipelined responses can arrive out of order, clients MUST match
        //# responses to outstanding queries on the same TCP connection using the
        //# Message ID.  If the response contains a question section, the client
        //# MUST match the QNAME, QCLASS, and QTYPE fields.
        // Because max_in_flight == 2, ONLY 2 frames are on the wire initially,
        // and their TXIDs MUST be distinct (never two 0x1111 concurrently!).
        assert_eq!(batch1.len(), 2, "max_in_flight=2 must cap wire concurrency");
        let tx0 = u16::from_be_bytes([batch1[0][0], batch1[0][1]]);
        let tx1 = u16::from_be_bytes([batch1[1][0], batch1[1][1]]);
        assert_ne!(
            tx0, tx1,
            "RFC 7766 §6.2.1: colliding 16-bit TXIDs must never be in flight simultaneously"
        );

        // Reply OUT OF ORDER: answer batch1[1] first, then batch1[0]!
        srv.push_from_peer(&frame_packet(&batch1[1]));
        rt.run_until_stalled();
        assert_eq!(results.lock().len(), 1);

        // Answering one slot allows one deferred query (with non-colliding TXID) onto the wire.
        wire_buf.extend(srv.take_written_bytes());
        let batch2 = decode_all_frames(&mut wire_buf);
        assert_eq!(batch2.len(), 1);
        let tx2 = u16::from_be_bytes([batch2[0][0], batch2[0][1]]);
        // `batch1[0]` is still in flight; its TXID must NOT collide with `tx2`!
        assert_ne!(tx2, tx0);

        // Now reply to `batch1[0]` -> frees TXID `tx0` so the colliding query finally goes out!
        srv.push_from_peer(&frame_packet(&batch1[0]));
        rt.run_until_stalled();

        wire_buf.extend(srv.take_written_bytes());
        let batch3 = decode_all_frames(&mut wire_buf);
        assert_eq!(batch3.len(), 1);

        // Reply to remaining two frames out of order.
        srv.push_from_peer(&frame_packet(&batch3[0]));
        srv.push_from_peer(&frame_packet(&batch2[0]));
        rt.run_until_stalled();

        let done = results.lock();
        assert_eq!(done.len(), 4);
        for (idx, res) in done.iter() {
            let reply = res.as_ref().expect("all 4 queries succeed");
            assert_eq!(
                reply[11],
                (*idx + 1) as u8,
                "each caller must receive its exact tag despite out-of-order and colliding TXIDs"
            );
        }

        shutdown.trigger();
        rt.run_until_stalled();
        assert_eq!(rt.pending_tasks(), 0);
    });

    // Also verify the `!Send` local orchestration path under `FakeLocalRuntime`.
    FakeLocalRuntime::enter(|rt| {
        let bucket = Rc::new(RefCell::new(RuntimeBucket::<MemoryDuplex>::new()));
        let shutdown = Arc::new(ShutdownSignal::new());
        let config = DnsPoolConfig::default();
        let key = server_key(5302);
        let (client_end, server_end) = MemoryDuplex::pair();
        let client_cell = Rc::new(RefCell::new(Some(client_end)));
        let dials = Rc::new(AtomicUsize::new(0));
        let done = Rc::new(RefCell::new(Vec::new()));

        for tag in 1u8..=2 {
            let bucket = Rc::clone(&bucket);
            let shutdown = Arc::clone(&shutdown);
            let key = key.clone();
            let client_cell = Rc::clone(&client_cell);
            let dials = Rc::clone(&dials);
            let done = Rc::clone(&done);
            FakeLocalRuntime::spawn_local(async move {
                let query =
                    FramedDnsQuery::encode(&make_query_packet(0x4000 + u16::from(tag), tag))
                        .unwrap();
                let res =
                    execute_pooled_framed::<MemoryDuplex, MemoryDuplex, FakeDnsTransport, _, _, _>(
                        &bucket,
                        key,
                        query,
                        Duration::from_secs(10),
                        config,
                        &shutdown,
                        || {
                            let client_cell = Rc::clone(&client_cell);
                            let dials = Rc::clone(&dials);
                            async move {
                                dials.fetch_add(1, Ordering::SeqCst);
                                Ok(client_cell.borrow_mut().take().unwrap())
                            }
                        },
                        FakeLocalSpawner,
                    )
                    .await
                    .unwrap();
                done.borrow_mut().push(res);
            });
        }

        rt.run_until_stalled();
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        let mut buf = server_end.take_written_bytes();
        let frames = decode_all_frames(&mut buf);
        assert_eq!(frames.len(), 2);
        // Reply in reverse order.
        server_end.push_from_peer(&frame_packet(&frames[1]));
        server_end.push_from_peer(&frame_packet(&frames[0]));
        rt.run_until_stalled();
        assert_eq!(done.borrow().len(), 2);

        shutdown.trigger();
        rt.run_until_stalled();
        assert_eq!(rt.pending_tasks(), 0);
    });
}

// ── 3. Cancellation: pre-wire deferred, sibling-alive, and all-orphaned ──────

#[test]
fn framed_mux_cancellation_before_wire_with_sibling_and_all_orphaned_eviction() {
    FakeRuntime::enter(|rt| {
        let shutdown = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_bg = Arc::clone(&evicted);
        let (client, server) = MemoryDuplex::pair();
        let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            client,
            Duration::from_secs(10),
            4,
            Arc::clone(&shutdown),
            move |_| evicted_bg.store(true, Ordering::SeqCst),
        );
        FakeRuntime::spawn_send(driver.run());

        // Step A: Submit Q1 (TXID 0xAAAA) and colliding Q_deferred (TXID 0xAAAA),
        // then cancel Q_deferred BEFORE it hits the wire -> connection stays usable!
        let h_q1 = handle.clone();
        let q1_res = Arc::new(Mutex::new(None));
        let q1_res_bg = Arc::clone(&q1_res);
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0xAAAA, 1)).unwrap();
            *q1_res_bg.lock() = Some(h_q1.send_query(q, ConnReuse::Fresh).await);
        });
        rt.run_until_stalled();

        // Now send Q_deferred (same TXID 0xAAAA) inside a poll-once block so it
        // enters `deferred` and immediately drops.
        let h_def = handle.clone();
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0xAAAA, 2)).unwrap();
            let mut fut = std::pin::pin!(h_def.send_query(q, ConnReuse::Reused));
            let _ = poll_once(fut.as_mut()).await;
        });
        rt.run_until_stalled();
        assert!(
            handle.is_usable(),
            "canceling a query before wire admission must NOT taint the connection"
        );

        // Step B: Submit sibling Q2 (TXID 0xBBBB), then cancel Q_orphan (TXID 0xCCCC)
        // AFTER Q_orphan is written to the wire while Q2 is still live!
        let h_q2 = handle.clone();
        let q2_res = Arc::new(Mutex::new(None));
        let q2_res_bg = Arc::clone(&q2_res);
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0xBBBB, 3)).unwrap();
            *q2_res_bg.lock() = Some(h_q2.send_query(q, ConnReuse::Reused).await);
        });
        rt.run_until_stalled();

        // Keep Q_orphan's future alive across one `run_until_stalled` so it hits the wire,
        // then drop it via an explicit signal.
        let drop_orphan = Arc::new(ShutdownSignal::new());
        let drop_orphan_bg = Arc::clone(&drop_orphan);
        let h_orphan = handle.clone();
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0xCCCC, 4)).unwrap();
            let sub = ShutdownSubscription::new(drop_orphan_bg);
            let mut send_fut = std::pin::pin!(h_orphan.send_query(q, ConnReuse::Reused));
            std::future::poll_fn(|cx| {
                if sub.poll_triggered(cx) {
                    return Poll::Ready(());
                }
                let _ = send_fut.as_mut().poll(cx);
                Poll::Pending
            })
            .await;
        });
        rt.run_until_stalled();

        let mut wire = server.take_written_bytes();
        let frames = decode_all_frames(&mut wire);
        assert_eq!(
            frames.len(),
            3,
            "Q1, Q2, Q_orphan written (canceled Q_deferred never written)"
        );

        // Drop Q_orphan while Q1 & Q2 are still live!
        drop_orphan.trigger();
        rt.run_until_stalled();
        assert!(
            !handle.is_usable(),
            "orphaned wire query synchronously marks handle non-usable for new callers"
        );
        assert!(
            !evicted.load(Ordering::SeqCst),
            "live siblings Q1 & Q2 must NOT be disrupted when Q_orphan cancels"
        );

        // Deliver Q_orphan's late reply -> orphaned_in_flight drops back to 0!
        server.push_from_peer(&frame_packet(&frames[2]));
        rt.run_until_stalled();
        assert!(
            handle.is_usable(),
            "receiving late orphaned reply clears taint and restores usability"
        );

        // Deliver Q1 and Q2 replies -> both siblings succeed cleanly!
        server.push_from_peer(&frame_packet(&frames[0]));
        server.push_from_peer(&frame_packet(&frames[1]));
        rt.run_until_stalled();
        let _ = expect_framed_reply(q1_res.lock().take().unwrap());
        let _ = expect_framed_reply(q2_res.lock().take().unwrap());

        // Step C: Now cancel the SOLE in-flight query (simulating blackholed server):
        // handle flips non-usable synchronously AND driver immediately closes & evicts!
        let drop_sole = Arc::new(ShutdownSignal::new());
        let drop_sole_bg = Arc::clone(&drop_sole);
        let h_sole = handle.clone();
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0xDDDD, 5)).unwrap();
            let sub = ShutdownSubscription::new(drop_sole_bg);
            let mut send_fut = std::pin::pin!(h_sole.send_query(q, ConnReuse::Reused));
            std::future::poll_fn(|cx| {
                if sub.poll_triggered(cx) {
                    return Poll::Ready(());
                }
                let _ = send_fut.as_mut().poll(cx);
                Poll::Pending
            })
            .await;
        });
        rt.run_until_stalled();
        drop_sole.trigger();
        rt.run_until_stalled();
        assert!(!handle.is_usable());
        assert!(
            evicted.load(Ordering::SeqCst),
            "sole orphaned in-flight query must close and evict immediately"
        );
        assert_eq!(rt.pending_tasks(), 0);
    });
}

// ── 4. Virtual-clock idle timeout (RFC 7766 §6.2.3), shutdown & peer FIN ─────

#[test]
fn framed_mux_virtual_clock_idle_timeout_shutdown_and_peer_eof() {
    FakeRuntime::enter(|rt| {
        let shutdown = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_bg = Arc::clone(&evicted);
        let (client, server) = MemoryDuplex::pair();
        let idle_timeout = Duration::from_secs(10);
        let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            client,
            idle_timeout,
            4,
            Arc::clone(&shutdown),
            move |_| evicted_bg.store(true, Ordering::SeqCst),
        );
        FakeRuntime::spawn_send(driver.run());

        // Complete query 1 at t = 0.
        let h1 = handle.clone();
        let r1 = Arc::new(Mutex::new(None));
        let r1_bg = Arc::clone(&r1);
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0x1001, 1)).unwrap();
            *r1_bg.lock() = Some(h1.send_query(q, ConnReuse::Fresh).await);
        });
        rt.run_until_stalled();
        let mut buf = server.take_written_bytes();
        let frames = decode_all_frames(&mut buf);
        server.push_from_peer(&frame_packet(&frames[0]));
        rt.run_until_stalled();
        let _ = expect_framed_reply(r1.lock().take().unwrap());

        // Advance to idle_timeout - 1 ms -> connection MUST still be alive!
        rt.advance_and_drive(Duration::from_millis(9_999));
        assert!(handle.is_usable());
        assert!(!evicted.load(Ordering::SeqCst));

        // Send query 2 -> resets idle timer!
        let h2 = handle.clone();
        let r2 = Arc::new(Mutex::new(None));
        let r2_bg = Arc::clone(&r2);
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0x1002, 2)).unwrap();
            *r2_bg.lock() = Some(h2.send_query(q, ConnReuse::Reused).await);
        });
        rt.run_until_stalled();
        let mut buf2 = server.take_written_bytes();
        let frames2 = decode_all_frames(&mut buf2);
        server.push_from_peer(&frame_packet(&frames2[0]));
        rt.run_until_stalled();
        let _ = expect_framed_reply(r2.lock().take().unwrap());

        // Advance 5s (past original t=10s deadline, but only 5s after query 2) -> STILL alive!
        rt.advance_and_drive(Duration::from_secs(5));
        assert!(handle.is_usable());
        assert!(!evicted.load(Ordering::SeqCst));

        // Advance another 5s (now 10s idle after query 2) -> evicted cleanly at exact virtual deadline!
        //= references/rfc/rfc7766.txt#section-6.2.3
        //= type=test
        //# To mitigate the risk of unintentional server overload, DNS clients
        //# MUST take care to minimise the idle time of established DNS-over-TCP
        //# sessions made to any individual server.  DNS clients SHOULD close the
        //# TCP connection of an idle session, unless an idle timeout has been
        //# established using some other signalling mechanism, for example,
        //# [edns-tcp-keepalive].
        rt.advance_and_drive(Duration::from_secs(5));
        assert!(!handle.is_usable());
        assert!(evicted.load(Ordering::SeqCst));
        assert_eq!(rt.pending_tasks(), 0);

        // Sending on closed handle returns RetryDisposition::Retryable.
        let (_, closed_retry) = expect_framed_failed(rt.block_on(handle.send_query(
            FramedDnsQuery::encode(&make_query_packet(0x1003, 3)).unwrap(),
            ConnReuse::Reused,
        )));
        assert_eq!(closed_retry, RetryDisposition::Retryable);

        // Peer idle FIN evicts cleanly without error.
        let evicted_eof = Arc::new(AtomicBool::new(false));
        let evicted_eof_bg = Arc::clone(&evicted_eof);
        let (client2, server2) = MemoryDuplex::pair();
        let (handle2, driver2) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            client2,
            Duration::from_secs(10),
            4,
            Arc::clone(&shutdown),
            move |_| evicted_eof_bg.store(true, Ordering::SeqCst),
        );
        FakeRuntime::spawn_send(driver2.run());
        rt.run_until_stalled();
        assert!(handle2.is_usable());
        server2.close_from_peer();
        rt.run_until_stalled();
        assert!(!handle2.is_usable());
        assert!(evicted_eof.load(Ordering::SeqCst));
        assert_eq!(rt.pending_tasks(), 0);
    });
}

// ── 5. Error classification, retry eligibility, framing, write errors & LRU ──

#[test]
fn framed_mux_error_classification_retry_vs_no_masking_and_bucket_lru() {
    FakeRuntime::enter(|rt| {
        let shutdown = Arc::new(ShutdownSignal::new());

        // 5a. Fresh conn ZeroLengthFrame -> Framing, Terminal (no masking).
        {
            let (client, server) = MemoryDuplex::pair();
            let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            let res = Arc::new(Mutex::new(None));
            let res_bg = Arc::clone(&res);
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2001, 1)).unwrap();
                *res_bg.lock() = Some(handle.send_query(q, ConnReuse::Fresh).await);
            });
            rt.run_until_stalled();
            server.push_from_peer(&[0x00, 0x00]);
            rt.run_until_stalled();
            let (error, retry) = expect_framed_failed(res.lock().take().unwrap());
            assert_eq!(retry, RetryDisposition::Terminal);
            assert_eq!(
                error,
                DnsError::Framing(crate::dns::DnsFramingKind::ZeroLengthFrame)
            );
        }

        // 5b. Fresh conn TruncatedMidFrameEof -> UnexpectedEof, Terminal.
        {
            let (client, server) = MemoryDuplex::pair();
            let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            let res = Arc::new(Mutex::new(None));
            let res_bg = Arc::clone(&res);
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2002, 1)).unwrap();
                *res_bg.lock() = Some(handle.send_query(q, ConnReuse::Fresh).await);
            });
            rt.run_until_stalled();
            server.push_from_peer(&[0x00, 0x10, 0x20, 0x02]);
            server.close_from_peer();
            rt.run_until_stalled();
            let (error, retry) = expect_framed_failed(res.lock().take().unwrap());
            assert_eq!(retry, RetryDisposition::Terminal);
            assert!(matches!(error, DnsError::UnexpectedEof));
        }

        // 5c. Sole in-flight wrong-TXID frame is delivered to caller for ExchangeMachine
        //     validation, then connection closes.
        {
            let (client, server) = MemoryDuplex::pair();
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_bg = Arc::clone(&evicted);
            let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                move |_| evicted_bg.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());
            let res = Arc::new(Mutex::new(None));
            let res_bg = Arc::clone(&res);
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2003, 1)).unwrap();
                *res_bg.lock() = Some(handle.send_query(q, ConnReuse::Fresh).await);
            });
            rt.run_until_stalled();
            let wrong = make_query_packet(0x9999, 7);
            server.push_from_peer(&frame_packet(&wrong));
            rt.run_until_stalled();
            assert_eq!(expect_framed_reply(res.lock().take().unwrap()), wrong);
            assert!(evicted.load(Ordering::SeqCst));
        }

        // 5d. Multi in-flight unknown TXID frame fails with Framing and closes.
        {
            let (client, server) = MemoryDuplex::pair();
            let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            let r1 = Arc::new(Mutex::new(None));
            let r2 = Arc::new(Mutex::new(None));
            let (r1_bg, r2_bg) = (Arc::clone(&r1), Arc::clone(&r2));
            let (h1, h2) = (handle.clone(), handle.clone());
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2004, 1)).unwrap();
                *r1_bg.lock() = Some(h1.send_query(q, ConnReuse::Fresh).await);
            });
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2005, 2)).unwrap();
                *r2_bg.lock() = Some(h2.send_query(q, ConnReuse::Reused).await);
            });
            rt.run_until_stalled();
            server.push_from_peer(&frame_packet(&make_query_packet(0x8888, 9)));
            rt.run_until_stalled();
            for slot in [&r1, &r2] {
                let (error, retry) = expect_framed_failed(slot.lock().take().unwrap());
                assert_eq!(retry, RetryDisposition::Terminal);
                assert_eq!(
                    error,
                    DnsError::Framing(crate::dns::DnsFramingKind::UnexpectedMessageId {
                        actual: 0x8888,
                    })
                );
            }
        }

        // 5d-2. Multi in-flight truncated (< 2-byte) frame fails with ResponseFrameTooShort.
        {
            let (client, server) = MemoryDuplex::pair();
            let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            let r1 = Arc::new(Mutex::new(None));
            let r2 = Arc::new(Mutex::new(None));
            let (r1_bg, r2_bg) = (Arc::clone(&r1), Arc::clone(&r2));
            let (h1, h2) = (handle.clone(), handle.clone());
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2006, 1)).unwrap();
                *r1_bg.lock() = Some(h1.send_query(q, ConnReuse::Fresh).await);
            });
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2007, 2)).unwrap();
                *r2_bg.lock() = Some(h2.send_query(q, ConnReuse::Reused).await);
            });
            rt.run_until_stalled();
            server.push_from_peer(&[0x00, 0x01, 0xAA]);
            rt.run_until_stalled();
            for slot in [&r1, &r2] {
                let (error, retry) = expect_framed_failed(slot.lock().take().unwrap());
                assert_eq!(retry, RetryDisposition::Terminal);
                assert_eq!(
                    error,
                    DnsError::Framing(crate::dns::DnsFramingKind::ResponseFrameTooShort {
                        actual: 1,
                    })
                );
            }
        }

        // 5e. Unsolicited frame on idle connection evicts cleanly.
        {
            let (client, server) = MemoryDuplex::pair();
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_bg = Arc::clone(&evicted);
            let (_handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                move |_| evicted_bg.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();
            server.push_from_peer(&frame_packet(&make_query_packet(0x7777, 1)));
            rt.run_until_stalled();
            assert!(evicted.load(Ordering::SeqCst));
        }

        // 5f. Write zero + read/write IO error paths.
        for mode in 0..3u8 {
            let (client, server) = MemoryDuplex::pair();
            match mode {
                0 => client.inject_write_zero_once(),
                1 => client.inject_write_error(io::ErrorKind::BrokenPipe),
                _ => {}
            }
            let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            let res = Arc::new(Mutex::new(None));
            let res_bg = Arc::clone(&res);
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2010 + u16::from(mode), 1))
                    .unwrap();
                *res_bg.lock() = Some(handle.send_query(q, ConnReuse::Reused).await);
            });
            rt.run_until_stalled();
            if mode == 2 {
                server.inject_read_error(io::ErrorKind::ConnectionReset);
                rt.run_until_stalled();
            }
            let (error, retry) = expect_framed_failed(res.lock().take().unwrap());
            assert_eq!(
                retry,
                RetryDisposition::Retryable,
                "reused connection IO error (mode {mode}) should be retryable"
            );
            assert!(matches!(error, DnsError::Io { .. }));
        }

        // 5f-2. Reused connection permanent / timeout I/O errors are NOT retried.
        for bad_kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::InvalidData,
            io::ErrorKind::TimedOut,
        ] {
            let (client, server) = MemoryDuplex::pair();
            let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                client,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            let res = Arc::new(Mutex::new(None));
            let res_bg = Arc::clone(&res);
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x2020, 1)).unwrap();
                *res_bg.lock() = Some(handle.send_query(q, ConnReuse::Reused).await);
            });
            rt.run_until_stalled();
            server.inject_read_error(bad_kind);
            rt.run_until_stalled();
            let (error, retry) = expect_framed_failed(res.lock().take().unwrap());
            assert_eq!(
                retry,
                RetryDisposition::Terminal,
                "reused connection error kind {bad_kind:?} must not be transparently retried"
            );
            assert_eq!(error.io_kind(), Some(bad_kind));
        }

        // 5g. FramedDnsQuery shorter than 2-byte Message ID header rejected
        //     at encode time before touching any connection.
        {
            assert_eq!(
                FramedDnsQuery::encode(&[0xAA]),
                Err(DnsError::Framing(
                    crate::dns::DnsFramingKind::QueryFrameTooShort { actual: 1 }
                ))
            );
        }

        // 5h. Bounded LRU bucket capacity (`max_server_buckets = 2`).
        {
            let mut idle_bucket = IdlePoolBucket::new();
            let now = FakeRuntime::now();
            let lim = IdlePoolLimits {
                max_idle_per_key: 2,
                max_buckets: 2,
            };
            assert!(idle_bucket.push(1u8, "a", now, lim).is_empty());
            assert!(idle_bucket.push(1u8, "b", now, lim).is_empty());
            let evicted = idle_bucket.push(1u8, "c", now, lim); // drops oldest "a"
            assert_eq!(evicted, vec!["a"]);
            assert!(idle_bucket.push(2u8, "d", now, lim).is_empty());
            let evicted_lru = idle_bucket.push(3u8, "e", now, lim); // LRU evicts key 1 ("b","c")
            assert_eq!(idle_bucket.len(), 2);
            assert!(!idle_bucket.contains_key(&1));
            assert!(evicted_lru.contains(&"b") && evicted_lru.contains(&"c"));

            // max_idle_per_key == 0 evicts immediately.
            assert_eq!(
                idle_bucket.push(
                    4u8,
                    "z",
                    now,
                    IdlePoolLimits {
                        max_idle_per_key: 0,
                        max_buckets: 2,
                    }
                ),
                vec!["z"]
            );

            // Virtual-clock expiry in IdlePoolBucket::pop_fresh.
            let pop2 = idle_bucket.pop_fresh(
                &2,
                now.plus(Duration::from_secs(5)),
                Duration::from_secs(10),
            );
            assert_eq!(pop2.conn, Some("d"));
            assert!(pop2.discarded.is_empty());
            let pop3 = idle_bucket.pop_fresh(
                &3,
                now.plus(Duration::from_secs(15)),
                Duration::from_secs(10),
            );
            assert_eq!(pop3.conn, None);
            assert_eq!(pop3.discarded, vec!["e"]);
        }

        // 5i. DnsConnPool::with_config + drop triggers shutdown cleanly.
        let pool = DnsConnPool::with_config(DnsPoolConfig::default());
        assert!(!pool.shutdown.is_triggered());
        let sig = Arc::clone(&pool.shutdown);
        drop(pool);
        assert!(sig.is_triggered());
        assert_eq!(rt.pending_tasks(), 0);
    });
}

// ── 6. DoH pool unit tests (H1 keep-alive, Inline H2, Spawned H2 + GOAWAY) ──

#[cfg(feature = "doh")]
#[derive(Clone, Copy)]
struct FakeHyperExec;

#[cfg(feature = "doh")]
impl<F> hyper::rt::Executor<F> for FakeHyperExec
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, fut: F) {
        FakeRuntime::spawn_send(fut);
    }
}

#[cfg(feature = "doh")]
#[test]
fn doh_pool_h1_keepalive_inline_h2_and_spawned_h2_virtual_clock_and_goaway() {
    use std::convert::Infallible;

    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;

    use super::doh::{
        DohServerKey, execute_doh_h1_reusable, execute_doh_inline_h2_reusable, handshake_h1_conn,
        handshake_inline_h2, handshake_pooled_h2, send_doh_h2_request,
    };
    use crate::dns::config::parse_doh_endpoint_url;

    let endpoint = parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap();
    let key = DohServerKey::from_endpoint("127.0.0.1:443".parse().unwrap(), &endpoint);
    assert_eq!(key.authority.as_ref(), "dns.example.test");

    // 6a. HTTP/1.1 keep-alive reuse, Connection: close, and idle timeout check.
    FakeRuntime::enter(|rt| {
        let (client, server) = MemoryDuplex::pair();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_srv = Arc::clone(&req_count);
        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let req_count_srv = Arc::clone(&req_count_srv);
                async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let n = req_count_srv.fetch_add(1, Ordering::SeqCst);
                    let mut builder = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message");
                    if n == 1 {
                        builder = builder.header(http::header::CONNECTION, "close");
                    }
                    Ok::<_, Infallible>(builder.body(Full::new(body)).unwrap())
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(server, svc)
                .await;
        });

        let h1 = rt
            .block_on(handshake_h1_conn::<_, FakeDnsTransport>(client))
            .unwrap();
        assert!(!h1.is_expired(FakeRuntime::now(), Duration::from_secs(30)));

        // Query 1: kept alive!
        let pkt1 = make_query_packet(0x5001, 1);
        let (reply1, kept1) =
            expect_doh_reply(rt.block_on(execute_doh_h1_reusable::<_, FakeDnsTransport>(
                h1,
                &endpoint,
                &pkt1,
                ConnReuse::Fresh,
            )));
        assert_eq!(reply1.packet, pkt1);
        let kept1 = kept1.expect("H1 connection without Connection: close stays reusable");
        assert!(kept1.is_expired(
            FakeRuntime::now().plus(Duration::from_secs(31)),
            Duration::from_secs(30)
        ));

        // Query 2: server sends `Connection: close` -> returned `keep` is None!
        let pkt2 = make_query_packet(0x5002, 2);
        let (reply2, kept2) =
            expect_doh_reply(rt.block_on(execute_doh_h1_reusable::<_, FakeDnsTransport>(
                kept1,
                &endpoint,
                &pkt2,
                ConnReuse::Reused,
            )));
        assert_eq!(reply2.packet, pkt2);
        assert!(kept2.is_none(), "Connection: close must discard H1 socket");
        assert_eq!(req_count.load(Ordering::SeqCst), 2);
    });

    // 6b. Inline HTTP/2 keep-alive reuse + virtual-clock idle expiry + Drop cleanup.
    FakeRuntime::enter(|rt| {
        let (client, server) = MemoryDuplex::pair();
        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                let body = req.into_body().collect().await.unwrap().to_bytes();
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(Full::new(body))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(FakeHyperExec)
                .serve_connection(server, svc)
                .await;
        });

        let inline_h2 = rt
            .block_on(handshake_inline_h2::<_, FakeDnsTransport>(client))
            .unwrap();
        let pkt1 = make_query_packet(0x5101, 1);
        let (reply1, kept1) = expect_doh_reply(rt.block_on(execute_doh_inline_h2_reusable::<
            _,
            FakeDnsTransport,
        >(
            inline_h2,
            &endpoint,
            &pkt1,
            ConnReuse::Fresh,
        )));
        assert_eq!(reply1.packet, pkt1);
        let kept1 = kept1.expect("inline H2 connection stays reusable");
        assert!(kept1.is_usable(FakeRuntime::now(), Duration::from_secs(30)));
        assert!(!kept1.is_usable(
            FakeRuntime::now().plus(Duration::from_secs(31)),
            Duration::from_secs(30)
        ));

        let pkt2 = make_query_packet(0x5102, 2);
        let (reply2, kept2) = expect_doh_reply(rt.block_on(execute_doh_inline_h2_reusable::<
            _,
            FakeDnsTransport,
        >(
            kept1,
            &endpoint,
            &pkt2,
            ConnReuse::Reused,
        )));
        assert_eq!(reply2.packet, pkt2);
        drop(kept2);
        rt.run_until_stalled();
    });

    // 6c. Spawned HTTP/2 driver: virtual-clock idle timeout eviction (0 ms real wait).
    FakeRuntime::enter(|rt| {
        let (client, server) = MemoryDuplex::pair();
        let shutdown = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_bg = Arc::clone(&evicted);

        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                let body = req.into_body().collect().await.unwrap().to_bytes();
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(Full::new(body))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(FakeHyperExec)
                .serve_connection(server, svc)
                .await;
        });

        let (handle, driver) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                client,
                Duration::from_secs(30),
                Arc::clone(&shutdown),
                move |_| evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        FakeRuntime::spawn_send(driver);

        let pkt = make_query_packet(0x5201, 1);
        let reply = expect_doh_reply(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
            &handle,
            &endpoint,
            &pkt,
            ConnReuse::Fresh,
        )));
        assert_eq!(reply.packet, pkt);
        assert!(handle.is_usable());

        // Advance 29.999s -> still alive.
        rt.advance_and_drive(Duration::from_millis(29_999));
        assert!(!evicted.load(Ordering::SeqCst));
        assert!(handle.is_usable());

        // Advance final 1ms -> idle timeout evicts and tears down cleanly!
        rt.advance_and_drive(Duration::from_millis(1));
        assert!(evicted.load(Ordering::SeqCst));
    });

    // 6d. Spawned HTTP/2 driver: server GOAWAY evicts handle immediately while
    //     draining an already-accepted stream.
    FakeRuntime::enter(|rt| {
        let (client, server) = MemoryDuplex::pair();
        let shutdown = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_bg = Arc::clone(&evicted);
        let send_goaway = Arc::new(ShutdownSignal::new());
        let send_goaway_srv = Arc::clone(&send_goaway);
        let release_reply = Arc::new(ShutdownSignal::new());
        let release_reply_srv = Arc::clone(&release_reply);
        let arrived = Arc::new(AtomicBool::new(false));
        let arrived_srv = Arc::clone(&arrived);

        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let arrived_srv = Arc::clone(&arrived_srv);
                let release_reply_srv = Arc::clone(&release_reply_srv);
                async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    arrived_srv.store(true, Ordering::SeqCst);
                    let sub = ShutdownSubscription::new(release_reply_srv);
                    std::future::poll_fn(|cx| {
                        if sub.poll_triggered(cx) {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                    .await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(http::header::CONTENT_TYPE, "application/dns-message")
                            .body(Full::new(body))
                            .unwrap(),
                    )
                }
            });
            let mut conn = std::pin::pin!(
                hyper::server::conn::http2::Builder::new(FakeHyperExec)
                    .serve_connection(server, svc)
            );
            let goaway_sub = ShutdownSubscription::new(send_goaway_srv);
            let mut goaway_sent = false;
            let _ = std::future::poll_fn(|cx| {
                if !goaway_sent && goaway_sub.poll_triggered(cx) {
                    conn.as_mut().graceful_shutdown();
                    goaway_sent = true;
                }
                conn.as_mut().poll(cx)
            })
            .await;
        });

        let (handle, driver) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                client,
                Duration::from_secs(30),
                Arc::clone(&shutdown),
                move |_| evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        FakeRuntime::spawn_send(driver);

        let pkt = make_query_packet(0x5301, 1);
        let h_req = handle.clone();
        let ep_req = endpoint.clone();
        let pkt_req = pkt.clone();
        let inflight_res = Arc::new(Mutex::new(None));
        let inflight_res_bg = Arc::clone(&inflight_res);
        FakeRuntime::spawn_send(async move {
            *inflight_res_bg.lock() = Some(
                send_doh_h2_request::<FakeDnsTransport>(
                    &h_req,
                    &ep_req,
                    &pkt_req,
                    ConnReuse::Fresh,
                )
                .await,
            );
        });
        rt.run_until_stalled();
        assert!(arrived.load(Ordering::SeqCst));

        // Trigger server GOAWAY while stream #1 is still open!
        send_goaway.trigger();
        rt.run_until_stalled();

        // A new concurrent request submitted while the server is draining MUST
        // observe `H2ConnAction::Evict` and `RetryDisposition::Retryable`
        // immediately so the pool evicts Conn #1 and retries on a fresh
        // connection without disturbing stream #1.
        let pkt2 = make_query_packet(0x5302, 2);
        let (_, rejected_retry, rejected_conn) = expect_doh_failed(rt.block_on(
            send_doh_h2_request::<FakeDnsTransport>(&handle, &endpoint, &pkt2, ConnReuse::Reused),
        ));
        assert_eq!(rejected_conn, H2ConnAction::Evict);
        assert_eq!(rejected_retry, RetryDisposition::Retryable);
        rt.run_until_stalled();
        assert!(
            evicted.load(Ordering::SeqCst),
            "GOAWAY must evict the handle from the pool before the in-flight stream ends"
        );
        assert!(!handle.is_usable());

        // Release the in-flight response -> accepted stream STILL finishes cleanly!
        release_reply.trigger();
        rt.run_until_stalled();
        let reply = expect_doh_reply(inflight_res.lock().take().unwrap());
        assert_eq!(reply.packet, pkt);
        assert_eq!(rt.pending_tasks(), 0);
    });

    // 6e. DoH error branches across H2, H1, and Inline H2:
    //     oversized query (build_doh_request), closed handle ready(), non-200 status,
    //     empty body, single-stream RST_STREAM (mid-body & headers), REFUSED_STREAM,
    //     handshake_inline_h2 EOF, reused-closed H1/Inline H2 `RetryDisposition::Retryable`, and
    //     run_h2_driver ShutdownSignal eviction.
    FakeRuntime::enter(|rt| {
        use bytes::Bytes;
        use http_body_util::StreamBody;
        use hyper::body::Frame;

        // Oversized packet rejected before touching network on H2, H1, and inline H2.
        let oversized = vec![0u8; 65_536];

        // 1) Spawned H2 error branches + ShutdownSignal immediate eviction.
        let (client, server) = MemoryDuplex::pair();
        let shutdown = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_bg = Arc::clone(&evicted);
        let req_idx = Arc::new(AtomicUsize::new(0));
        let req_idx_srv = Arc::clone(&req_idx);
        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let req_idx_srv = Arc::clone(&req_idx_srv);
                async move {
                    let _ = req.into_body().collect().await;
                    let idx = req_idx_srv.fetch_add(1, Ordering::SeqCst);
                    match idx {
                        0 => Ok::<_, io::Error>(
                            Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(
                                    Full::new(Bytes::from_static(&[0u8; 12]))
                                        .map_err(|never| match never {})
                                        .boxed(),
                                )
                                .unwrap(),
                        ),
                        1 => Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(http::header::CONTENT_TYPE, "application/dns-message")
                            .body(
                                Full::new(Bytes::new())
                                    .map_err(|never| match never {})
                                    .boxed(),
                            )
                            .unwrap()),
                        2 => Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "single stream reset",
                        )),
                        3 => {
                            // Emit one chunk then fail mid-body -> triggers mid-body frame error.
                            let stream = futures_util::stream::iter([
                                Ok(Frame::data(Bytes::from_static(&[1, 2, 3, 4]))),
                                Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "mid-body reset",
                                )),
                            ]);
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(StreamBody::new(stream).boxed())
                                .unwrap())
                        }
                        _ => {
                            // Oversized streamed body (> 65535 bytes) triggers append_bounded_dns_chunk err.
                            let big = vec![0xABu8; 70_000];
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(
                                    Full::new(Bytes::from(big))
                                        .map_err(|never| match never {})
                                        .boxed(),
                                )
                                .unwrap())
                        }
                    }
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(FakeHyperExec)
                .serve_connection(server, svc)
                .await;
        });

        let (handle, driver) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                client,
                Duration::from_secs(30),
                Arc::clone(&shutdown),
                move |_| evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        FakeRuntime::spawn_send(driver);

        // Oversized packet rejected without evicting.
        let (_, big_retry, big_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &oversized,
                ConnReuse::Reused,
            )));
        assert_eq!(
            (big_retry, big_conn),
            (RetryDisposition::Terminal, H2ConnAction::Keep)
        );

        // HTTP 503 rejected without evicting.
        let (_, s503_retry, s503_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5401, 1),
                ConnReuse::Reused,
            )));
        assert_eq!(
            (s503_retry, s503_conn),
            (RetryDisposition::Terminal, H2ConnAction::Keep)
        );

        // Empty body rejected without evicting.
        let (_, empty_retry, empty_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5402, 2),
                ConnReuse::Reused,
            )));
        assert_eq!(
            (empty_retry, empty_conn),
            (RetryDisposition::Terminal, H2ConnAction::Keep)
        );

        // Single-stream reset before headers keeps H2 connection healthy (`H2ConnAction::Keep`).
        let (_, rst_retry, rst_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5403, 3),
                ConnReuse::Reused,
            )));
        assert_eq!(
            (rst_retry, rst_conn),
            (RetryDisposition::Terminal, H2ConnAction::Keep)
        );
        assert!(handle.is_usable());

        // Mid-body reset with partial data (`ResponseBodyState::Partial` -> `Terminal`).
        let (_, mid_retry, _) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5404, 4),
                ConnReuse::Reused,
            )));
        assert_eq!(mid_retry, RetryDisposition::Terminal);

        // Oversized response body (> 65535 bytes).
        let (_, resp_big_retry, resp_big_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5405, 5),
                ConnReuse::Reused,
            )));
        assert_eq!(
            (resp_big_retry, resp_big_conn),
            (RetryDisposition::Terminal, H2ConnAction::Keep)
        );

        // ShutdownSignal immediately evicts and tears down the H2 driver.
        shutdown.trigger();
        rt.run_until_stalled();
        assert!(evicted.load(Ordering::SeqCst));

        // Sending on closed handle fails inside `sender.ready().await`:
        // retry disposition follows `ConnReuse` (`Retryable` for Reused, `Terminal` for Fresh).
        let (_, closed_reused_retry, closed_reused_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5406, 6),
                ConnReuse::Reused,
            )));
        assert_eq!(
            (closed_reused_retry, closed_reused_conn),
            (RetryDisposition::Retryable, H2ConnAction::Evict)
        );

        let (_, closed_fresh_retry, closed_fresh_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5407, 7),
                ConnReuse::Fresh,
            )));
        assert_eq!(
            (closed_fresh_retry, closed_fresh_conn),
            (RetryDisposition::Terminal, H2ConnAction::Evict)
        );

        // 2) H1 oversized query + reused closed socket retryable + HTTP 503.
        let (h1_client, h1_server) = MemoryDuplex::pair();
        let h1 = rt
            .block_on(handshake_h1_conn::<_, FakeDnsTransport>(h1_client))
            .unwrap();
        let (_, h1_big_retry, _) =
            expect_doh_failed(rt.block_on(execute_doh_h1_reusable::<_, FakeDnsTransport>(
                h1,
                &endpoint,
                &oversized,
                ConnReuse::Fresh,
            )));
        assert_eq!(h1_big_retry, RetryDisposition::Terminal);
        drop(h1_server);

        let (h1_c2, h1_s2) = MemoryDuplex::pair();
        let h1_2 = rt
            .block_on(handshake_h1_conn::<_, FakeDnsTransport>(h1_c2))
            .unwrap();
        h1_s2.close_from_peer();
        let (_, h1_eof_retry, _) =
            expect_doh_failed(rt.block_on(execute_doh_h1_reusable::<_, FakeDnsTransport>(
                h1_2,
                &endpoint,
                &make_query_packet(0x5410, 1),
                ConnReuse::Reused,
            )));
        assert_eq!(h1_eof_retry, RetryDisposition::Retryable);

        // 3) Inline H2 handshake write-error cleanup + oversized query + reused closed socket + HTTP 503.
        let (ih2_bad_c, _ih2_bad_s) = MemoryDuplex::pair();
        ih2_bad_c.inject_write_error(io::ErrorKind::BrokenPipe);
        let ih2_bad_res = rt.block_on(handshake_inline_h2::<_, FakeDnsTransport>(ih2_bad_c));
        assert!(
            ih2_bad_res.is_err(),
            "inline H2 handshake must propagate write errors and clear its executor"
        );

        let (ih2_c, ih2_s) = MemoryDuplex::pair();
        let ih2_req_idx = Arc::new(AtomicUsize::new(0));
        let ih2_req_idx_srv = Arc::clone(&ih2_req_idx);
        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let ih2_req_idx_srv = Arc::clone(&ih2_req_idx_srv);
                async move {
                    let _ = req.into_body().collect().await;
                    let idx = ih2_req_idx_srv.fetch_add(1, Ordering::SeqCst);
                    if idx == 0 {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(Full::new(Bytes::from_static(&[0u8; 12])))
                                .unwrap(),
                        )
                    } else {
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header(http::header::CONTENT_TYPE, "application/dns-message")
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(FakeHyperExec)
                .serve_connection(ih2_s, svc)
                .await;
        });

        let ih2 = rt
            .block_on(handshake_inline_h2::<_, FakeDnsTransport>(ih2_c))
            .unwrap();
        // Oversized packet rejected without touching wire.
        let (_, ih2_big_retry, _) = expect_doh_failed(rt.block_on(
            execute_doh_inline_h2_reusable::<_, FakeDnsTransport>(
                ih2,
                &endpoint,
                &oversized,
                ConnReuse::Fresh,
            ),
        ));
        assert_eq!(ih2_big_retry, RetryDisposition::Terminal);

        // Fresh inline H2 where peer closes right after handshake -> reused socket EOF is retryable.
        let (ih2_c2, ih2_s2) = MemoryDuplex::pair();
        let ih2_s2_close = ih2_s2.clone();
        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(FakeHyperExec)
                .serve_connection(ih2_s2, svc)
                .await;
        });
        let ih2_2 = rt
            .block_on(handshake_inline_h2::<_, FakeDnsTransport>(ih2_c2))
            .unwrap();
        // First query hits HTTP 503 -> non-retryable, discards conn; test closed EOF on a third conn.
        let (_, ih2_503_retry, _) = expect_doh_failed(rt.block_on(
            execute_doh_inline_h2_reusable::<_, FakeDnsTransport>(
                ih2_2,
                &endpoint,
                &make_query_packet(0x5419, 1),
                ConnReuse::Fresh,
            ),
        ));
        assert_eq!(ih2_503_retry, RetryDisposition::Terminal);
        ih2_s2_close.close_from_peer();

        let (ih2_c3, ih2_s3) = MemoryDuplex::pair();
        let ih2_s3_close = ih2_s3.clone();
        let close_gate = Arc::new(ShutdownSignal::new());
        let close_gate_srv = Arc::clone(&close_gate);
        FakeRuntime::spawn_send(async move {
            let svc = service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            });
            let mut conn = std::pin::pin!(
                hyper::server::conn::http2::Builder::new(FakeHyperExec)
                    .serve_connection(ih2_s3, svc)
            );
            let sub = ShutdownSubscription::new(close_gate_srv);
            let _ = std::future::poll_fn(|cx| {
                if sub.poll_triggered(cx) {
                    return Poll::Ready(());
                }
                let _ = conn.as_mut().poll(cx);
                Poll::Pending
            })
            .await;
        });
        let ih2_3 = rt
            .block_on(handshake_inline_h2::<_, FakeDnsTransport>(ih2_c3))
            .unwrap();
        close_gate.trigger();
        ih2_s3_close.close_from_peer();
        rt.run_until_stalled();
        let (_, ih2_eof_retry, _) = expect_doh_failed(rt.block_on(
            execute_doh_inline_h2_reusable::<_, FakeDnsTransport>(
                ih2_3,
                &endpoint,
                &make_query_packet(0x5420, 1),
                ConnReuse::Reused,
            ),
        ));
        assert_eq!(ih2_eof_retry, RetryDisposition::Retryable);
    });
}

// ── 7. Large-frame buffer resize, burst yield, dial races, and bucket LRU ────

#[test]
fn framed_mux_large_frame_burst_yield_dial_races_and_bucket_capacity() {
    FakeRuntime::enter(|rt| {
        let shutdown = Arc::new(ShutdownSignal::new());

        // 7a. Large response (> 4096 bytes) grows and shrinks read_buf cleanly,
        //     write_buf > 64 KiB shrinks, write/flush Pending & EINTR recover,
        //     and 20-query burst hits MAX_DRIVER_PASSES cooperative yield.
        let (client, server) = MemoryDuplex::pair();
        client.set_chunk_limits(512, 512);
        client.inject_interrupted_once();
        client.inject_write_and_flush_pending_once();
        let (handle, driver) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            client,
            Duration::from_secs(10),
            32,
            Arc::clone(&shutdown),
            |_| {},
        );
        FakeRuntime::spawn_send(driver.run());

        let mut slots = Vec::new();
        for i in 0..20u16 {
            let h = handle.clone();
            let slot = Arc::new(Mutex::new(None));
            let slot_bg = Arc::clone(&slot);
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x6000 + i, i as u8)).unwrap();
                let reuse = if i == 0 {
                    ConnReuse::Fresh
                } else {
                    ConnReuse::Reused
                };
                let res = h.send_query(q, reuse).await;
                *slot_bg.lock() = Some(res);
            });
            slots.push(slot);
        }
        rt.run_until_stalled();

        let mut wire = server.take_written_bytes();
        let sent = decode_all_frames(&mut wire);
        assert_eq!(sent.len(), 20);
        // Reply to query 0 with a 6000-byte payload (> INITIAL_READ_BUF_BYTES = 4096)
        // and the rest with normal 12-byte replies.
        for (i, pkt) in sent.iter().enumerate() {
            let mut reply = pkt.clone();
            if i == 0 {
                reply.resize(6000, 0x5A);
            }
            server.push_from_peer(&frame_packet(&reply));
        }
        rt.run_until_stalled();
        for (i, slot) in slots.iter().enumerate() {
            let reply = expect_framed_reply(slot.lock().take().unwrap());
            if i == 0 {
                assert_eq!(reply.len(), 6000);
            } else {
                assert_eq!(reply.len(), 12);
            }
        }

        // Idle read error (UnexpectedEof) closes & evicts cleanly.
        server.inject_read_error(io::ErrorKind::UnexpectedEof);
        rt.run_until_stalled();
        assert!(!handle.is_usable());

        // 7b. UnexpectedEof read error while in-flight maps to DnsError::UnexpectedEof.
        let (c_eof, s_eof) = MemoryDuplex::pair();
        let (h_eof, d_eof) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            c_eof,
            Duration::from_secs(10),
            4,
            Arc::clone(&shutdown),
            |_| {},
        );
        FakeRuntime::spawn_send(d_eof.run());
        let eof_res = Arc::new(Mutex::new(None));
        let eof_res_bg = Arc::clone(&eof_res);
        FakeRuntime::spawn_send(async move {
            let q = FramedDnsQuery::encode(&make_query_packet(0x6100, 1)).unwrap();
            let res = h_eof.send_query(q, ConnReuse::Fresh).await;
            *eof_res_bg.lock() = Some(res);
        });
        rt.run_until_stalled();
        s_eof.inject_read_error(io::ErrorKind::UnexpectedEof);
        rt.run_until_stalled();
        let (error, retry) = expect_framed_failed(eof_res.lock().take().unwrap());
        assert!(matches!(error, DnsError::UnexpectedEof));
        assert_eq!(retry, RetryDisposition::Terminal);

        // 7c. Dial failure broadcast, leader cancellation handoff, and
        //     `RuntimeBucket` LRU eviction in `execute_pooled_framed`.
        let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
        let small_cfg = DnsPoolConfig {
            max_server_buckets: 2,
            ..DnsPoolConfig::default()
        };
        let fail_key = server_key(6201);
        let dial_gate = Arc::new(ShutdownSignal::new());
        let fail_results = Arc::new(Mutex::new(Vec::new()));
        for tag in 1u8..=2 {
            let bucket = Arc::clone(&bucket);
            let shutdown = Arc::clone(&shutdown);
            let fail_key = fail_key.clone();
            let dial_gate = Arc::clone(&dial_gate);
            let fail_results = Arc::clone(&fail_results);
            FakeRuntime::spawn_send(async move {
                let q = FramedDnsQuery::encode(&make_query_packet(0x6200 + u16::from(tag), tag))
                    .unwrap();
                let res =
                    execute_pooled_framed::<MemoryDuplex, MemoryDuplex, FakeDnsTransport, _, _, _>(
                        &bucket,
                        fail_key,
                        q,
                        Duration::from_secs(10),
                        small_cfg,
                        &shutdown,
                        || {
                            let sub = ShutdownSubscription::new(Arc::clone(&dial_gate));
                            async move {
                                std::future::poll_fn(|cx| {
                                    if sub.poll_triggered(cx) {
                                        Poll::Ready(())
                                    } else {
                                        Poll::Pending
                                    }
                                })
                                .await;
                                Err(DnsError::Connect {
                                    kind: io::ErrorKind::ConnectionRefused,
                                    os_code: None,
                                    message: "dial refused".to_owned(),
                                })
                            }
                        },
                        FakeSendSpawner,
                    )
                    .await;
                fail_results.lock().push(res);
            });
        }
        rt.run_until_stalled();
        dial_gate.trigger();
        rt.run_until_stalled();
        let failed = fail_results.lock();
        assert_eq!(failed.len(), 2);
        assert!(
            failed
                .iter()
                .all(|r| matches!(r, Err(DnsError::Connect { .. })))
        );
        drop(failed);

        // Leader cancellation handoff: cancel leader mid-dial; follower wakes
        // with `DialOutcome::LeaderCanceled`, dials fresh, and succeeds.
        {
            let lc_bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let lc_key = server_key(6299);
            let pkt_l = make_query_packet(0x6290, 90);
            let pkt_f = make_query_packet(0x6291, 91);
            let leader_dials = Arc::new(AtomicUsize::new(0));
            let leader_dials_bg = Arc::clone(&leader_dials);
            let follower_res = Arc::new(Mutex::new(None));
            let follower_res_bg = Arc::clone(&follower_res);

            let mut leader_fut = Box::pin(execute_pooled_framed::<
                MemoryDuplex,
                MemoryDuplex,
                FakeDnsTransport,
                _,
                _,
                _,
            >(
                &lc_bucket,
                lc_key.clone(),
                FramedDnsQuery::encode(&pkt_l).unwrap(),
                Duration::from_secs(10),
                DnsPoolConfig::default(),
                &shutdown,
                move || {
                    let leader_dials_bg = Arc::clone(&leader_dials_bg);
                    async move {
                        leader_dials_bg.fetch_add(1, Ordering::SeqCst);
                        std::future::pending::<Result<MemoryDuplex, DnsError>>().await
                    }
                },
                FakeSendSpawner,
            ));
            assert!(rt.block_on(poll_once(leader_fut.as_mut())).is_pending());
            assert_eq!(leader_dials.load(Ordering::SeqCst), 1);

            let lc_bucket_f = Arc::clone(&lc_bucket);
            let sh_f = Arc::clone(&shutdown);
            let lc_key_f = lc_key.clone();
            let pkt_f_bg = pkt_f.clone();
            FakeRuntime::spawn_send(async move {
                let res =
                    execute_pooled_framed::<MemoryDuplex, MemoryDuplex, FakeDnsTransport, _, _, _>(
                        &lc_bucket_f,
                        lc_key_f,
                        FramedDnsQuery::encode(&pkt_f_bg).unwrap(),
                        Duration::from_secs(10),
                        DnsPoolConfig::default(),
                        &sh_f,
                        || {
                            let pkt_f_bg = pkt_f_bg.clone();
                            async move {
                                let (c, s) = MemoryDuplex::pair();
                                s.push_from_peer(&frame_packet(&pkt_f_bg));
                                Ok(c)
                            }
                        },
                        FakeSendSpawner,
                    )
                    .await;
                *follower_res_bg.lock() = Some(res);
            });
            rt.run_until_stalled();
            assert!(follower_res.lock().is_none());

            drop(leader_fut);
            rt.run_until_stalled();
            assert_eq!(follower_res.lock().take().unwrap().unwrap()[11], 91);
        }

        // Eviction of dead handle + LRU bucket capacity enforcement.
        let retry_key = server_key(6202);
        let dial_num = Arc::new(AtomicUsize::new(0));
        let dial_num_bg = Arc::clone(&dial_num);
        let retry_bucket = Arc::clone(&bucket);
        let retry_shutdown = Arc::clone(&shutdown);
        let retry_res = Arc::new(Mutex::new(None));
        let retry_res_bg = Arc::clone(&retry_res);
        let (stale_c, stale_s) = MemoryDuplex::pair();
        stale_s.close_from_peer();
        let (stale_h, stale_d) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            stale_c,
            Duration::from_secs(10),
            4,
            Arc::clone(&shutdown),
            |_| {},
        );
        drop(stale_d);
        assert_eq!(
            super::install_framed_handle(&retry_bucket, &retry_key, stale_h, 0, small_cfg),
            super::PoolInstall::Installed
        );
        for extra_port in [6203u16, 6204u16] {
            let (ec, _es) = MemoryDuplex::pair();
            let (eh, _ed) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                ec,
                Duration::from_secs(10),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            assert_eq!(
                super::install_framed_handle(
                    &retry_bucket,
                    &server_key(extra_port),
                    eh,
                    0,
                    small_cfg
                ),
                super::PoolInstall::Installed
            );
            let _ = super::acquire_framed_from_bucket(
                &retry_bucket,
                &server_key(extra_port + 10),
                small_cfg,
            );
        }

        FakeRuntime::spawn_send(async move {
            let pkt = make_query_packet(0x6222, 42);
            let q = FramedDnsQuery::encode(&pkt).unwrap();
            let res =
                execute_pooled_framed::<MemoryDuplex, MemoryDuplex, FakeDnsTransport, _, _, _>(
                    &retry_bucket,
                    retry_key,
                    q,
                    Duration::from_secs(10),
                    small_cfg,
                    &retry_shutdown,
                    || {
                        let dial_num_bg = Arc::clone(&dial_num_bg);
                        let pkt = pkt.clone();
                        async move {
                            let _ = dial_num_bg.fetch_add(1, Ordering::SeqCst);
                            let (c, s) = MemoryDuplex::pair();
                            s.push_from_peer(&frame_packet(&pkt));
                            Ok(c)
                        }
                    },
                    FakeSendSpawner,
                )
                .await;
            *retry_res_bg.lock() = Some(res);
        });
        rt.run_until_stalled();
        assert_eq!(retry_res.lock().take().unwrap().unwrap()[11], 42);
        assert_eq!(dial_num.load(Ordering::SeqCst), 1);
        assert!(bucket.lock().framed.len() <= small_cfg.max_server_buckets);

        shutdown.trigger();
        rt.run_until_stalled();
        assert_eq!(rt.pending_tasks(), 0);

        // 7d. Flush error on framed stream + >64 KiB write_buf shrink + genuine
        //     2-stage unpooled `retries == 1` fallback on `execute_pooled_framed`.
        {
            let sh = Arc::new(ShutdownSignal::new());
            let (c_fl, _s_fl) = MemoryDuplex::pair();
            c_fl.inject_flush_error(io::ErrorKind::BrokenPipe);
            let (h_fl, d_fl) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                c_fl,
                Duration::from_secs(10),
                4,
                Arc::clone(&sh),
                |_| {},
            );
            FakeRuntime::spawn_send(d_fl.run());
            let (error, retry) = expect_framed_failed(rt.block_on(h_fl.send_query(
                FramedDnsQuery::encode(&make_query_packet(0x6301, 1)).unwrap(),
                ConnReuse::Reused,
            )));
            assert_eq!(retry, RetryDisposition::Retryable);
            assert!(matches!(error, DnsError::Io { .. }));

            // Large write (> 64 KiB across two 36 KiB queries) triggers write_buf shrink_to.
            let (c_big, s_big) = MemoryDuplex::pair();
            let (h_big, d_big) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                c_big,
                Duration::from_secs(10),
                4,
                Arc::clone(&sh),
                |_| {},
            );
            FakeRuntime::spawn_send(d_big.run());
            let mut big1 = make_query_packet(0x6302, 1);
            big1.resize(36_000, 0x11);
            let mut big2 = make_query_packet(0x6303, 2);
            big2.resize(36_000, 0x22);
            let (h1, h2) = (h_big.clone(), h_big.clone());
            let (r1, r2) = (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)));
            let (r1_bg, r2_bg) = (Arc::clone(&r1), Arc::clone(&r2));
            FakeRuntime::spawn_send(async move {
                let res = h1
                    .send_query(FramedDnsQuery::encode(&big1).unwrap(), ConnReuse::Fresh)
                    .await;
                *r1_bg.lock() = Some(res);
            });
            FakeRuntime::spawn_send(async move {
                let res = h2
                    .send_query(FramedDnsQuery::encode(&big2).unwrap(), ConnReuse::Reused)
                    .await;
                *r2_bg.lock() = Some(res);
            });
            rt.run_until_stalled();
            let mut wbuf = s_big.take_written_bytes();
            let sent = decode_all_frames(&mut wbuf);
            assert_eq!(sent.len(), 2);
            s_big.push_from_peer(&frame_packet(&make_query_packet(0x6302, 1)));
            s_big.push_from_peer(&frame_packet(&make_query_packet(0x6303, 2)));
            rt.run_until_stalled();
            let _ = expect_framed_reply(r1.lock().take().unwrap());
            let _ = expect_framed_reply(r2.lock().take().unwrap());

            // Genuine two-stage unpooled fallback (`retries == 1`):
            // 1) Pre-seeded LIVE handle checks out as `ConnReuse::Reused`;
            //    both queries hit its wire, then peer EOF closes it -> both fail
            //    with `RetryDisposition::Retryable` and advance `retries` from 0 -> 1.
            // 2) Dial 0 (re-pooled close-after-one server) answers `pkt_a`
            //    (`completed_replies == 1`) then EOF -> `pkt_b` fails with
            //    `RetryDisposition::Retryable` while `retries == 1`, executing the
            //    dedicated unpooled dial 1 (which is NOT installed in the bucket)!
            let fb_bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let fb_key = server_key(6309);
            let (sc, ss) = MemoryDuplex::pair();
            let evict_b = Arc::clone(&fb_bucket);
            let evict_k = fb_key.clone();
            let (sh_live, sd_live) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                sc,
                Duration::from_secs(10),
                4,
                Arc::clone(&sh),
                move |id| super::evict_framed_id(&evict_b, &evict_k, id),
            );
            assert_eq!(
                super::install_framed_handle(
                    &fb_bucket,
                    &fb_key,
                    sh_live,
                    0,
                    DnsPoolConfig::default()
                ),
                super::PoolInstall::Installed
            );
            FakeRuntime::spawn_send(sd_live.run());

            let pkt_a = make_query_packet(0x6310, 10);
            let pkt_b = make_query_packet(0x6311, 11);
            let dial_seq = Arc::new(AtomicUsize::new(0));
            let res_a = Arc::new(Mutex::new(None));
            let res_b = Arc::new(Mutex::new(None));
            for (pkt, out_slot) in [
                (pkt_a.clone(), Arc::clone(&res_a)),
                (pkt_b.clone(), Arc::clone(&res_b)),
            ] {
                let fb_bucket = Arc::clone(&fb_bucket);
                let sh = Arc::clone(&sh);
                let fb_key = fb_key.clone();
                let dial_seq = Arc::clone(&dial_seq);
                let pkt_a = pkt_a.clone();
                let pkt_b = pkt_b.clone();
                FakeRuntime::spawn_send(async move {
                    let q = FramedDnsQuery::encode(&pkt).unwrap();
                    let r = execute_pooled_framed::<
                        MemoryDuplex,
                        MemoryDuplex,
                        FakeDnsTransport,
                        _,
                        _,
                        _,
                    >(
                        &fb_bucket,
                        fb_key,
                        q,
                        Duration::from_secs(10),
                        DnsPoolConfig::default(),
                        &sh,
                        || {
                            let dial_seq = Arc::clone(&dial_seq);
                            let pkt_a = pkt_a.clone();
                            let pkt_b = pkt_b.clone();
                            async move {
                                let n = dial_seq.fetch_add(1, Ordering::SeqCst);
                                let (c, s) = MemoryDuplex::pair();
                                if n == 0 {
                                    // Close-after-one: answer ONLY pkt_a then EOF!
                                    s.push_from_peer(&frame_packet(&pkt_a));
                                    s.close_from_peer();
                                } else {
                                    // Dedicated unpooled retry answers pkt_b!
                                    s.push_from_peer(&frame_packet(&pkt_b));
                                }
                                Ok(c)
                            }
                        },
                        FakeSendSpawner,
                    )
                    .await;
                    *out_slot.lock() = Some(r);
                });
            }
            // Both queries are now in flight on the pre-seeded live handle; 0 dials yet!
            rt.run_until_stalled();
            assert_eq!(dial_seq.load(Ordering::SeqCst), 0);
            let mut pre_buf = ss.take_written_bytes();
            assert_eq!(decode_all_frames(&mut pre_buf).len(), 2);

            // Peer closes stale conn -> both retry (`retries == 1`) -> dial 0 answers pkt_a
            // and closes -> pkt_b triggers dedicated unpooled fallback (dial 1)!
            ss.close_from_peer();
            rt.run_until_stalled();
            assert_eq!(res_a.lock().take().unwrap().unwrap()[11], 10);
            assert_eq!(res_b.lock().take().unwrap().unwrap()[11], 11);
            assert_eq!(dial_seq.load(Ordering::SeqCst), 2);
            assert!(
                fb_bucket.lock().framed.contains_key(&fb_key)
                    && !fb_bucket.lock().framed.has_conn(&fb_key),
                "dial 1 must run unpooled via retries == 1 fallback rather than installing into bucket"
            );

            sh.trigger();
            rt.run_until_stalled();
        }
    });
}

#[cfg(feature = "doh")]
struct TokioDuplex(MemoryDuplex);

#[cfg(feature = "doh")]
impl tokio::io::AsyncRead for TokioDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut tmp = vec![0u8; buf.remaining().min(4096)];
        let mut rbuf = hyper::rt::ReadBuf::new(&mut tmp);
        match hyper::rt::Read::poll_read(Pin::new(&mut self.0), cx, rbuf.unfilled()) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(rbuf.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(feature = "doh")]
impl tokio::io::AsyncWrite for TokioDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        hyper::rt::Write::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        hyper::rt::Write::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        hyper::rt::Write::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

#[cfg(feature = "doh")]
#[test]
fn doh_refused_stream_unpolled_drop_idle_race_and_multi_idle_retry() {
    use super::doh::{DohServerKey, handshake_h1_conn, handshake_pooled_h2, send_doh_h2_request};
    use crate::dns::config::parse_doh_endpoint_url;

    FakeRuntime::enter(|rt| {
        let endpoint = parse_doh_endpoint_url("https://dns.test/dns-query").unwrap();

        // 1. Real h2::Reason::REFUSED_STREAM returns `RetryDisposition::Retryable` and
        //    `H2ConnAction::Keep`, leaving the multiplexed H2 connection healthy for the retry!
        let (c_ref, s_ref) = MemoryDuplex::pair();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_srv = Arc::clone(&req_count);
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_ref)).await.unwrap();
            while let Some(Ok((_req, mut respond))) = server.accept().await {
                let idx = req_count_srv.fetch_add(1, Ordering::SeqCst);
                if idx == 0 {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                } else {
                    let resp = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(bytes::Bytes::from(make_query_packet(0x5501, 77)), true)
                        .unwrap();
                }
            }
        });

        let sh = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_bg = Arc::clone(&evicted);
        let (handle, driver) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                c_ref,
                Duration::from_secs(30),
                Arc::clone(&sh),
                move |_| evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        FakeRuntime::spawn_send(driver);

        let (_, refused_retry, refused_conn) =
            expect_doh_failed(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &make_query_packet(0x5501, 1),
                ConnReuse::Fresh,
            )));
        assert_eq!(
            refused_retry,
            RetryDisposition::Retryable,
            "RFC 9113 §8.7 REFUSED_STREAM must be retryable even on fresh connections"
        );
        assert_eq!(
            refused_conn,
            H2ConnAction::Keep,
            "single-stream REFUSED_STREAM must keep healthy H2 connection pooled"
        );
        assert!(handle.is_usable());

        let retried_ok = expect_doh_reply(rt.block_on(send_doh_h2_request::<FakeDnsTransport>(
            &handle,
            &endpoint,
            &make_query_packet(0x5501, 2),
            ConnReuse::Reused,
        )));
        assert_eq!(retried_ok.packet[11], 77);
        assert_eq!(req_count.load(Ordering::SeqCst), 2);
        sh.trigger();
        rt.run_until_stalled();
        assert!(evicted.load(Ordering::SeqCst));

        // 2. Dropping an unpolled `run_h2_driver` future (State 0) must still run `on_evict`!
        let (c_drop, _s_drop) = MemoryDuplex::pair();
        let unpolled_evicted = Arc::new(AtomicBool::new(false));
        let unpolled_evicted_bg = Arc::clone(&unpolled_evicted);
        let sh2 = Arc::new(ShutdownSignal::new());
        let (_h_drop, unpolled_driver) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                c_drop,
                Duration::from_secs(30),
                Arc::clone(&sh2),
                move |_| unpolled_evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        drop(unpolled_driver);
        assert!(
            unpolled_evicted.load(Ordering::SeqCst),
            "dropping run_h2_driver before its first poll must still invoke on_evict"
        );

        // 3. `run_h2_driver` idle-expiry race window: when a caller enters
        //    `ActiveStreamGuard` right as `on_evict` runs, `run_h2_driver`
        //    re-checks `raced_active > 0`, enters `evicted_for_idle = true`,
        //    keeps driving `conn` until that active stream completes, and then
        //    exits cleanly without waiting for `ShutdownSignal`.
        let (c_race, s_race) = MemoryDuplex::pair();
        let stream_gate = Arc::new(ShutdownSignal::new());
        let stream_gate_srv = Arc::clone(&stream_gate);
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_race)).await.unwrap();
            while let Some(Ok((_req, mut respond))) = server.accept().await {
                let sub = ShutdownSubscription::new(Arc::clone(&stream_gate_srv));
                std::future::poll_fn(|cx| {
                    if sub.poll_triggered(cx) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(bytes::Bytes::from(make_query_packet(0x5502, 88)), true)
                    .unwrap();
            }
        });
        let sh_race = Arc::new(ShutdownSignal::new());
        let race_handle_slot: Arc<Mutex<Option<super::doh::PooledH2Handle>>> =
            Arc::new(Mutex::new(None));
        let race_handle_for_evict = Arc::clone(&race_handle_slot);
        let race_reply = Arc::new(Mutex::new(None));
        let race_reply_bg = Arc::clone(&race_reply);
        let endpoint_race = endpoint.clone();
        let (h_race, d_race) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                c_race,
                Duration::from_secs(5),
                Arc::clone(&sh_race),
                move |_| {
                    if let Some(h) = race_handle_for_evict.lock().take() {
                        let ep = endpoint_race.clone();
                        let reply_out = Arc::clone(&race_reply_bg);
                        let mut fut = Box::pin(async move {
                            let res = send_doh_h2_request::<FakeDnsTransport>(
                                &h,
                                &ep,
                                &make_query_packet(0x5502, 2),
                                ConnReuse::Reused,
                            )
                            .await;
                            *reply_out.lock() = Some(res);
                        });
                        // Poll once synchronously inside `on_evict` so
                        // `ActiveStreamGuard::enter` increments `active_streams`
                        // to 1 BEFORE `evict_guard.evict_now()` returns,
                        // deterministically exercising `raced_active > 0` and
                        // the `evicted_for_idle` drain loop.
                        let mut cx = Context::from_waker(Waker::noop());
                        assert!(fut.as_mut().poll(&mut cx).is_pending());
                        FakeRuntime::spawn_send(fut);
                    }
                },
            ))
            .unwrap();
        *race_handle_slot.lock() = Some(h_race);
        let driver_done = Arc::new(AtomicBool::new(false));
        let driver_done_bg = Arc::clone(&driver_done);
        FakeRuntime::spawn_send(async move {
            d_race.await;
            driver_done_bg.store(true, Ordering::SeqCst);
        });
        rt.run_until_stalled();
        rt.advance(Duration::from_secs(5));
        rt.run_until_stalled();
        assert!(
            !driver_done.load(Ordering::SeqCst),
            "run_h2_driver must stay alive in `evicted_for_idle` while raced stream is active"
        );
        assert!(race_reply.lock().is_none());

        stream_gate.trigger();
        rt.run_until_stalled();
        let reply = expect_doh_reply(
            race_reply
                .lock()
                .take()
                .expect("raced active stream must complete"),
        );
        assert_eq!(reply.packet[11], 88);
        assert!(
            driver_done.load(Ordering::SeqCst),
            "run_h2_driver must exit immediately once `evicted_for_idle` active streams hit 0"
        );
        sh_race.trigger();
        rt.run_until_stalled();

        // 4. `acquire_doh_from_bucket`, `install_h2_handle`, `evict_h2_id`,
        //    `clear_doh_dial`, `IdleH1Conn::is_expired`, and `DohPoolBucket::install_h2` capacity eviction.
        let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
        let cfg = DnsPoolConfig::default();
        let ep1 = parse_doh_endpoint_url("https://a.doh.test/dns-query").unwrap();
        let ep2 = parse_doh_endpoint_url("https://b.doh.test/dns-query").unwrap();
        let ep3 = parse_doh_endpoint_url("https://c.doh.test/dns-query").unwrap();
        let k1 = DohServerKey::from_endpoint("127.0.0.1:443".parse().unwrap(), &ep1);
        let k2 = DohServerKey::from_endpoint("127.0.0.1:444".parse().unwrap(), &ep2);
        let k3 = DohServerKey::from_endpoint("127.0.0.1:445".parse().unwrap(), &ep3);

        let (c_h1, _s_h1) = MemoryDuplex::pair();
        let h1_a = rt
            .block_on(handshake_h1_conn::<_, FakeDnsTransport>(c_h1))
            .unwrap();
        assert!(!h1_a.is_expired(FakeRuntime::now(), cfg.encrypted_idle_timeout));
        drop(h1_a);

        let (decision, bucket_gen) = super::acquire_doh_from_bucket::<_, FakeDnsTransport, _>(
            &bucket,
            &k1,
            cfg,
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::WaitForInFlightDial,
                idle_h1: IdleH1Policy::AllowIdle,
            },
        );
        assert_eq!(bucket_gen, 0);
        let DohAcquireDecision::LeadDial(slot) = decision else {
            panic!("expected LeadDial on empty bucket");
        };
        super::clear_doh_dial(&bucket, &k1, slot.id());

        assert_eq!(
            super::install_h2_handle::<_, FakeDnsTransport, _>(
                &bucket,
                &k1,
                handle.clone(),
                0,
                cfg
            ),
            super::PoolInstall::Installed
        );
        let (decision2, _) = super::acquire_doh_from_bucket::<_, FakeDnsTransport, _>(
            &bucket,
            &k1,
            cfg,
            DohAcquirePolicy {
                dial_wait: DialWaitPolicy::BypassInFlightDial,
                idle_h1: IdleH1Policy::DialFresh,
            },
        );
        assert!(matches!(decision2, DohAcquireDecision::LeadDial(_)));
        super::evict_h2_id(&bucket, &k1, handle.id());

        let mut cap_bucket = RuntimeBucket::<MemoryDuplex>::new();
        let _ =
            cap_bucket
                .doh
                .install_h2(&k1, handle.clone(), 2, PooledH2Handle::is_usable, |_| true);
        let _ =
            cap_bucket
                .doh
                .install_h2(&k2, handle.clone(), 2, PooledH2Handle::is_usable, |_| true);
        let install_k3 =
            cap_bucket
                .doh
                .install_h2(&k3, handle, 2, PooledH2Handle::is_usable, |_| true);
        assert!(install_k3.evicted_entry.is_some());
        assert_eq!(cap_bucket.doh.len(), 2);
        assert!(!cap_bucket.doh.contains_key(&k1));
        assert!(cap_bucket.doh.contains_key(&k2));
        assert!(cap_bucket.doh.contains_key(&k3));
    });
}

#[test]
fn async_io_tcp_multi_idle_stale_retry_and_txid_mismatch_eviction() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    // 1. Unit check for `FramedDnsQuery::matches_reply_txid`.
    let q = FramedDnsQuery::encode(&make_query_packet(0xABCD, 1)).unwrap();
    assert!(q.matches_reply_txid(&make_query_packet(0xABCD, 9)));
    assert!(!q.matches_reply_txid(&make_query_packet(0x1234, 9)));
    assert!(!q.matches_reply_txid(&[0xAB]));
    assert!(!q.matches_reply_txid(&[]));

    // 2. Real loopback server verifying:
    //    - Multi-idle stale bypass (`>= 2` peer-closed idle sockets -> single retry
    //      skips stale socket #1 and dials fresh socket #3).
    //    - Mismatched-TXID reply returns reply for diagnostics AND drops socket #3
    //      instead of returning it to `tcp_idle`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    let server_thread = std::thread::spawn(move || {
        // Accept BOTH initial sockets before replying to or closing either so
        // `join(q1, q2)` deterministically parks 2 distinct sockets in `tcp_idle`.
        let (mut s1, _) = listener.accept().unwrap();
        accepted_srv.fetch_add(1, Ordering::SeqCst);
        let (mut s2, _) = listener.accept().unwrap();
        accepted_srv.fetch_add(1, Ordering::SeqCst);
        for stream in [&mut s1, &mut s2] {
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).unwrap();
            let len = usize::from(u16::from_be_bytes(len_buf));
            let mut pkt = vec![0u8; len];
            stream.read_exact(&mut pkt).unwrap();
            stream.write_all(&frame_packet(&pkt)).unwrap();
        }
        drop((s1, s2));

        let (mut stream, _) = listener.accept().unwrap();
        accepted_srv.fetch_add(1, Ordering::SeqCst);
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).unwrap();
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut pkt = vec![0u8; len];
        stream.read_exact(&mut pkt).unwrap();
        let mut bad = pkt.clone();
        bad[0] ^= 0xFF;
        bad[1] ^= 0xFF;
        stream.write_all(&frame_packet(&bad)).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        accepted_srv.fetch_add(1, Ordering::SeqCst);
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).unwrap();
        let len = usize::from(u16::from_be_bytes(len_buf));
        let mut pkt = vec![0u8; len];
        stream.read_exact(&mut pkt).unwrap();
        stream.write_all(&frame_packet(&pkt)).unwrap();
    });

    struct LoopbackTestRuntime;
    impl RuntimeCompletion for LoopbackTestRuntime {
        type Mode = crate::SendMode;
        type Sleep = std::future::Ready<()>;
        fn now() -> MonoTime {
            crate::clock::MonoClock::system().now()
        }
        fn system_time() -> SystemTime {
            SystemTime::now()
        }
        fn sleep(_duration: Duration) -> Self::Sleep {
            std::future::ready(())
        }
        fn sleep_until(_deadline: MonoTime) -> Self::Sleep {
            std::future::ready(())
        }
        fn block_on<F: Future>(future: F) -> Result<F::Output, crate::AioductError> {
            Ok(smol::block_on(future))
        }
    }

    let pool = DnsConnPool::new();
    let rt_future = async {
        let q1 = FramedDnsQuery::encode(&make_query_packet(0x7001, 1)).unwrap();
        let q2 = FramedDnsQuery::encode(&make_query_packet(0x7002, 2)).unwrap();
        let (r1, r2) = futures_util::future::join(
            super::async_io_tcp_exchange::<LoopbackTestRuntime>(&pool, addr, q1),
            super::async_io_tcp_exchange::<LoopbackTestRuntime>(&pool, addr, q2),
        )
        .await;
        assert_eq!(r1.unwrap()[11], 1);
        assert_eq!(r2.unwrap()[11], 2);
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        {
            let b = pool.async_io_bucket::<LoopbackTestRuntime>();
            assert_eq!(b.lock().tcp_idle.idle_len(&addr), 2);
        }

        let q3 = FramedDnsQuery::encode(&make_query_packet(0x7003, 3)).unwrap();
        let r3 = super::async_io_tcp_exchange::<LoopbackTestRuntime>(&pool, addr, q3)
            .await
            .unwrap();
        assert_eq!(u16::from_be_bytes([r3[0], r3[1]]), 0x7003 ^ 0xFFFF);
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
        {
            let b = pool.async_io_bucket::<LoopbackTestRuntime>();
            assert_eq!(
                b.lock().tcp_idle.idle_len(&addr),
                1,
                "desynchronized socket #3 must be dropped instead of re-pooled"
            );
        }

        let q4 = FramedDnsQuery::encode(&make_query_packet(0x7004, 4)).unwrap();
        let r4 = super::async_io_tcp_exchange::<LoopbackTestRuntime>(&pool, addr, q4)
            .await
            .unwrap();
        assert_eq!(r4[11], 4);
        assert_eq!(accepted.load(Ordering::SeqCst), 4);
    };
    smol::block_on(rt_future);
    server_thread.join().unwrap();
}

#[cfg(feature = "doh")]
#[test]
fn reused_doh_error_policy_restricts_stream_reset_and_io_kinds() {
    use super::doh::{handshake_pooled_h2, send_doh_h2_request};
    use crate::dns::config::parse_doh_endpoint_url;
    use crate::dns::proto::doh::{DohRequestPhase, H2ConnState, classify_h2_error};

    // Live H2 error classification through `send_doh_h2_request` and `classify_h2_error`:
    //   a) Post-header body error with zero body bytes received must be Terminal (not Retryable).
    //   b) Socket ConnectionReset under H2ConnState::Open must Evict and Retry (Reused) before headers.
    //   c) Socket InvalidData / TimedOut under H2ConnState::Open must Evict and NOT Retry (Terminal).
    FakeRuntime::enter(|rt| {
        let endpoint = parse_doh_endpoint_url("https://dns.test/dns-query").unwrap();

        // 2a. Post-header empty-body reset -> Terminal (server already sent 200 OK headers
        //     and flushed them to the client before sending RST_STREAM(REFUSED_STREAM) with
        //     zero body bytes).
        let (c_post, s_post) = MemoryDuplex::pair();
        let send_reset_sig = Arc::new(ShutdownSignal::new());
        let send_reset_srv = Arc::clone(&send_reset_sig);
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_post)).await.unwrap();
            if let Some(Ok((_req, mut respond))) = server.accept().await {
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/dns-message")
                    .body(())
                    .unwrap();
                let mut send_stream = respond.send_response(resp, false).unwrap();
                // Drive the h2 connection so HEADERS flush onto the duplex before resetting.
                let sub = ShutdownSubscription::new(send_reset_srv);
                std::future::poll_fn(|cx| {
                    let _ = server.poll_accept(cx);
                    if sub.poll_triggered(cx) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                send_stream.send_reset(h2::Reason::REFUSED_STREAM);
            }
            // Drive the h2 server connection so RST_STREAM flushes to the peer.
            let _ = server.accept().await;
        });
        let shutdown = Arc::new(ShutdownSignal::new());
        let (handle, driver) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                c_post,
                Duration::from_secs(30),
                Arc::clone(&shutdown),
                |_| {},
            ))
            .unwrap();
        FakeRuntime::spawn_send(driver);
        let post_outcome = Arc::new(Mutex::new(None));
        let post_outcome_bg = Arc::clone(&post_outcome);
        let endpoint_bg = endpoint.clone();
        FakeRuntime::spawn_send(async move {
            let res = send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint_bg,
                &make_query_packet(0x7101, 1),
                ConnReuse::Reused,
            )
            .await;
            *post_outcome_bg.lock() = Some(res);
        });
        // Flush request + 200 OK HEADERS so client parks in `AfterHeaders` body read.
        rt.run_until_stalled();
        assert!(
            post_outcome.lock().is_none(),
            "client should be awaiting body frames after receiving 200 OK headers"
        );
        send_reset_sig.trigger();
        rt.run_until_stalled();
        match post_outcome
            .lock()
            .take()
            .expect("client should complete after RST_STREAM")
        {
            DohSendOutcome::Failed { retry, .. } => {
                assert_eq!(
                    retry,
                    RetryDisposition::Terminal,
                    "post-header body reset with empty wire must never retry"
                );
            }
            other => panic!("expected post-header reset failure, got {other:?}"),
        }
        shutdown.trigger();
        rt.run_until_stalled();

        // 2b & 2c. Direct classify_h2_error under H2ConnState::Open with real h2_transport error
        //          wrapping ConnectionReset vs InvalidData vs TimedOut.
        for (io_kind, expected_retry) in [
            (io::ErrorKind::ConnectionReset, RetryDisposition::Retryable),
            (io::ErrorKind::InvalidData, RetryDisposition::Terminal),
            (io::ErrorKind::TimedOut, RetryDisposition::Terminal),
        ] {
            let (c_io, s_io) = MemoryDuplex::pair();
            let s_io_ctrl = s_io.clone();
            FakeRuntime::spawn_send(async move {
                let mut server = h2::server::handshake(TokioDuplex(s_io)).await.unwrap();
                if let Some(Ok((_req, _respond))) = server.accept().await {
                    // Inject a read error on the client's rx pipe (`s_io.tx`) while the
                    // client request is in-flight waiting for response headers.
                    s_io_ctrl.inject_read_error(io_kind);
                }
            });
            let (sender, mut conn) = crate::h2_transport::handshake_with_clock::<
                crate::h2_transport::RuntimeH2Clock<FakeRuntime>,
                _,
                http_body_util::Full<bytes::Bytes>,
            >(
                c_io,
                crate::dns::driver::doh_http::doh_h2_local_settings(
                    crate::dns::driver::doh_http::DOH_HTTP2_WINDOW_BYTES,
                ),
            );
            rt.block_on(conn.flush_initial_preface()).unwrap();
            FakeRuntime::spawn_send(conn);
            let req = crate::dns::driver::doh::build_doh_request(
                &endpoint,
                crate::dns::driver::tls::DohHttpVersion::Http2,
                &make_query_packet(0x7102, 2),
            )
            .unwrap();
            let outcome = rt.block_on(sender.send_request(req)).unwrap_err();
            let proven_unprocessed = matches!(
                outcome,
                crate::h2_transport::H2SendOutcome::ProvenUnprocessed(_)
            );
            let err = outcome.into_error();
            let disp = classify_h2_error(
                &err,
                proven_unprocessed,
                H2ConnState::Open,
                ConnReuse::Reused,
                DohRequestPhase::BeforeHeaders,
            );
            assert_eq!(
                disp.conn,
                H2ConnAction::Evict,
                "fatal H2 io error ({io_kind:?}) under Open race must evict"
            );
            assert_eq!(
                disp.retry, expected_retry,
                "unexpected retry disposition for H2 io error ({io_kind:?}): {err:?}"
            );
        }
    });
}

#[cfg(feature = "doh")]
#[test]
fn reused_inline_h2_probes_idle_goaway_before_opening_stream() {
    use crate::dns::config::parse_doh_endpoint_url;
    use crate::dns::driver::pool::doh::{execute_doh_inline_h2_reusable, handshake_inline_h2};

    FakeRuntime::enter(|rt| {
        let endpoint = parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap();
        let (c_io, s_io) = MemoryDuplex::pair();
        let (goaway_tx, goaway_rx) = futures_channel::oneshot::channel::<()>();
        let saw_second_request = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_second_srv = Arc::clone(&saw_second_request);
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_io)).await.unwrap();
            let mut goaway_rx = std::pin::pin!(goaway_rx);
            // Answer the first request and keep polling `server` so the reply
            // flushes cleanly before `goaway_tx` triggers idle GOAWAY.
            let mut answered = false;
            std::future::poll_fn(|cx| {
                if goaway_rx.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(());
                }
                while let Poll::Ready(Some(Ok((_req, mut respond)))) = server.poll_accept(cx) {
                    if !answered {
                        answered = true;
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header(http::header::CONTENT_TYPE, "application/dns-message")
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(bytes::Bytes::from(make_query_packet(0x7201, 1)), true)
                            .unwrap();
                    } else {
                        saw_second_srv.store(true, std::sync::atomic::Ordering::Release);
                    }
                }
                Poll::Pending
            })
            .await;
            server.graceful_shutdown();
            let _ = std::future::poll_fn(|cx| {
                if let Poll::Ready(Some(Ok(_))) = server.poll_accept(cx) {
                    saw_second_srv.store(true, std::sync::atomic::Ordering::Release);
                }
                server.poll_closed(cx)
            })
            .await;
        });

        let h2 = rt
            .block_on(handshake_inline_h2::<_, FakeDnsTransport>(c_io))
            .unwrap();
        let (_reply, kept) = expect_doh_reply(rt.block_on(execute_doh_inline_h2_reusable::<
            _,
            FakeDnsTransport,
        >(
            h2,
            &endpoint,
            &make_query_packet(0x7201, 1),
            ConnReuse::Fresh,
        )));
        let reused = kept.expect("inline H2 connection should remain reusable after first reply");
        // Now trigger server GOAWAY while the client connection sits idle.
        let _ = goaway_tx.send(());
        rt.run_until_stalled();

        // Reused attempt probes the buffered GOAWAY before opening a second stream.
        let (err, retry, _) = expect_doh_failed(rt.block_on(execute_doh_inline_h2_reusable::<
            _,
            FakeDnsTransport,
        >(
            reused,
            &endpoint,
            &make_query_packet(0x7202, 2),
            ConnReuse::Reused,
        )));
        assert_eq!(retry, RetryDisposition::Retryable);
        assert!(
            matches!(
                err,
                DnsError::Http {
                    kind: crate::dns::DnsHttpKind::GoAway { .. },
                    ..
                } | DnsError::UnexpectedEof
            ),
            "expected GoAway or UnexpectedEof, got {err:?}"
        );
        assert!(
            !saw_second_request.load(std::sync::atomic::Ordering::Acquire),
            "reused inline H2 probe must detect idle GOAWAY without sending a second request"
        );
    });
}

#[cfg(feature = "doh")]
#[test]
fn doh_h2_eviction_drains_immediately_bounds_stalled_goaway_and_enforces_in_flight_cap() {
    use super::doh::{
        DohServerKey, execute_doh_inline_h2_reusable, handshake_inline_h2, handshake_pooled_h2,
        send_doh_h2_request,
    };
    use crate::dns::config::parse_doh_endpoint_url;
    use crate::dns::proto::doh::{DohRequestPhase, H2ConnState, classify_h2_error};
    use crate::error::{AioductError, HttpProtocolError};

    FakeRuntime::enter(|rt| {
        let endpoint = parse_doh_endpoint_url("https://dns.lifecycle.test/dns-query").unwrap();

        // 1. Dropping all PooledH2Handle clones terminates the background H2 driver
        //    immediately (zero wait for the 30s idle timeout) because the driver holds
        //    only `Arc<H2Control>`, not a cloned `H2Connection`.
        let (c_evict, s_evict) = MemoryDuplex::pair();
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_evict)).await.unwrap();
            let _ = server.accept().await;
        });
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_bg = Arc::clone(&evicted);
        let sh = Arc::new(ShutdownSignal::new());
        let (handle, driver) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                c_evict,
                Duration::from_secs(30),
                Arc::clone(&sh),
                move |_| evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        let driver_done = Arc::new(AtomicBool::new(false));
        let driver_done_bg = Arc::clone(&driver_done);
        FakeRuntime::spawn_send(async move {
            driver.await;
            driver_done_bg.store(true, Ordering::SeqCst);
        });
        rt.run_until_stalled();
        assert!(!driver_done.load(Ordering::SeqCst));
        drop(handle);
        rt.run_until_stalled();
        assert!(
            driver_done.load(Ordering::SeqCst),
            "evicted DoH H2 driver must terminate immediately without waiting 30s idle timeout"
        );
        assert!(evicted.load(Ordering::SeqCst));

        // 2. Stalled remote GOAWAY(NO_ERROR) with an accepted in-flight stream and
        //    the peer keeping the socket open stays alive during the grace window
        //    and exits cleanly once the 5s `DOH_H2_DRAIN_GRACE` elapses.
        let (c_drain, s_drain) = MemoryDuplex::pair();
        let (hold_tx, hold_rx) = futures_channel::oneshot::channel::<()>();
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_drain)).await.unwrap();
            let accepted = server.accept().await;
            // Send GOAWAY(NO_ERROR, last_stream_id >= 1) while holding stream 1 open.
            server.graceful_shutdown();
            let mut hold_rx = std::pin::pin!(hold_rx);
            let _ = std::future::poll_fn(|cx| {
                let _ = server.poll_accept(cx);
                if hold_rx.as_mut().poll(cx).is_ready() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            drop(accepted);
        });
        let drain_evicted = Arc::new(AtomicBool::new(false));
        let drain_evicted_bg = Arc::clone(&drain_evicted);
        let drain_done = Arc::new(AtomicBool::new(false));
        let drain_done_bg = Arc::clone(&drain_done);
        let sh2 = Arc::new(ShutdownSignal::new());
        let (h_drain, d_drain) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                c_drain,
                Duration::from_secs(30),
                Arc::clone(&sh2),
                move |_| drain_evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        FakeRuntime::spawn_send(async move {
            d_drain.await;
            drain_done_bg.store(true, Ordering::SeqCst);
        });
        let drain_req_res = Arc::new(Mutex::new(None));
        let drain_req_res_bg = Arc::clone(&drain_req_res);
        let ep_drain = endpoint.clone();
        let h_drain_req = h_drain.clone();
        FakeRuntime::spawn_send(async move {
            let out = send_doh_h2_request::<FakeDnsTransport>(
                &h_drain_req,
                &ep_drain,
                &make_query_packet(0x7301, 1),
                ConnReuse::Fresh,
            )
            .await;
            *drain_req_res_bg.lock() = Some(out);
        });
        rt.run_until_stalled();
        // Peer sent GOAWAY(NO_ERROR) so admission closed and the handle was evicted,
        // while the accepted stream is still stalling inside the 5s drain window.
        assert!(!h_drain.is_usable());
        assert!(drain_evicted.load(Ordering::SeqCst));
        assert!(
            !drain_done.load(Ordering::SeqCst),
            "draining DoH H2 driver must give accepted streams the 5s grace window"
        );
        rt.advance(Duration::from_secs(4));
        rt.run_until_stalled();
        assert!(!drain_done.load(Ordering::SeqCst));
        // Advance to 5s drain grace -> driver must exit cleanly and fail the stalled stream.
        rt.advance(Duration::from_secs(1));
        rt.run_until_stalled();
        assert!(
            drain_done.load(Ordering::SeqCst),
            "stalled GOAWAY DoH H2 driver must exit after 5s drain grace"
        );
        assert!(drain_req_res.lock().is_some());
        let _ = hold_tx.send(());
        drop(h_drain);

        // 3. Bucket acquisition claims ActiveStreamGuard under lock, enforces
        //    `max_in_flight_per_conn`, and blocks idle eviction while guards are held.
        let (c_cap, s_cap) = MemoryDuplex::pair();
        let (cap_stop_tx, cap_stop_rx) = futures_channel::oneshot::channel::<()>();
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_cap)).await.unwrap();
            let mut stop = std::pin::pin!(cap_stop_rx);
            let _ = std::future::poll_fn(|cx| {
                let _ = server.poll_accept(cx);
                if stop.as_mut().poll(cx).is_ready() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        });
        let cap_evicted = Arc::new(AtomicBool::new(false));
        let cap_evicted_bg = Arc::clone(&cap_evicted);
        let sh3 = Arc::new(ShutdownSignal::new());
        let (h_cap, d_cap) = rt
            .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                c_cap,
                Duration::from_secs(10),
                Arc::clone(&sh3),
                move |_| cap_evicted_bg.store(true, Ordering::SeqCst),
            ))
            .unwrap();
        FakeRuntime::spawn_send(d_cap);
        rt.run_until_stalled();

        let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
        let cfg = DnsPoolConfig {
            max_in_flight_per_conn: 2,
            encrypted_idle_timeout: Duration::from_secs(10),
            ..Default::default()
        };
        let key = DohServerKey::from_endpoint("127.0.0.1:443".parse().unwrap(), &endpoint);
        assert_eq!(
            super::install_h2_handle::<_, FakeDnsTransport, _>(
                &bucket,
                &key,
                h_cap.clone(),
                0,
                cfg
            ),
            super::PoolInstall::Installed
        );

        let default_policy = DohAcquirePolicy {
            dial_wait: DialWaitPolicy::WaitForInFlightDial,
            idle_h1: IdleH1Policy::AllowIdle,
        };
        let g1 = match super::acquire_doh_from_bucket::<_, FakeDnsTransport, _>(
            &bucket,
            &key,
            cfg,
            default_policy,
        )
        .0
        {
            DohAcquireDecision::UseH2 {
                permit: active_guard,
                ..
            } => active_guard,
            _ => panic!("expected UseH2 #1"),
        };
        let g2 = match super::acquire_doh_from_bucket::<_, FakeDnsTransport, _>(
            &bucket,
            &key,
            cfg,
            default_policy,
        )
        .0
        {
            DohAcquireDecision::UseH2 {
                permit: active_guard,
                ..
            } => active_guard,
            _ => panic!("expected UseH2 #2"),
        };

        // At cap (2/2), a 3rd acquire must not overload the same H2 handle.
        match super::acquire_doh_from_bucket::<_, FakeDnsTransport, _>(
            &bucket,
            &key,
            cfg,
            default_policy,
        )
        .0
        {
            DohAcquireDecision::LeadDial(slot) => {
                super::clear_doh_dial(&bucket, &key, slot.id());
            }
            _ => panic!("expected LeadDial once max_in_flight_per_conn is reached"),
        }

        // Advancing past idle_timeout while guards are held must NOT evict the handle.
        rt.advance(Duration::from_secs(15));
        rt.run_until_stalled();
        assert!(
            !cap_evicted.load(Ordering::SeqCst),
            "active stream guards claimed under bucket lock must prevent idle eviction"
        );
        drop(g1);
        // Once a slot frees up, bucket returns UseH2 again.
        let g3 = match super::acquire_doh_from_bucket::<_, FakeDnsTransport, _>(
            &bucket,
            &key,
            cfg,
            default_policy,
        )
        .0
        {
            DohAcquireDecision::UseH2 {
                permit: active_guard,
                ..
            } => active_guard,
            _ => panic!("expected UseH2 after slot freed"),
        };
        drop(g2);
        drop(g3);
        sh3.trigger();
        let _ = cap_stop_tx.send(());
        rt.run_until_stalled();

        // 4. Pooled DoH H2 active-stream keep-alive PING timeout uses virtual DnsTransport clock.
        let (c_ka, s_ka) = MemoryDuplex::pair();
        // Raw peer that sends initial SETTINGS, accepts the request bytes, and then goes
        // completely silent (never replies to keep-alive PINGs!).
        let _silent_peer = s_ka.clone();
        {
            let mut settings = bytes::BytesMut::new();
            crate::h2_proto::frame::encode_settings(&[], &mut settings);
            // Send server SETTINGS into c_ka's rx side.
            let mut s_mut = s_ka;
            rt.block_on(std::future::poll_fn(|cx| {
                hyper::rt::Write::poll_write(Pin::new(&mut s_mut), cx, &settings).map(|_| ())
            }));
            // Keep s_mut alive inside a background future that never answers PING.
            let (ka_stop_tx, ka_stop_rx) = futures_channel::oneshot::channel::<()>();
            FakeRuntime::spawn_send(async move {
                let _hold = s_mut;
                let _ = ka_stop_rx.await;
            });
            let sh4 = Arc::new(ShutdownSignal::new());
            let (h_ka, d_ka) = rt
                .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                    c_ka,
                    Duration::from_secs(20),
                    Arc::clone(&sh4),
                    |_| {},
                ))
                .unwrap();
            FakeRuntime::spawn_send(d_ka);
            let req_res = Arc::new(Mutex::new(None));
            let req_res_bg = Arc::clone(&req_res);
            let ep_ka = endpoint.clone();
            FakeRuntime::spawn_send(async move {
                let out = send_doh_h2_request::<FakeDnsTransport>(
                    &h_ka,
                    &ep_ka,
                    &make_query_packet(0x7401, 1),
                    ConnReuse::Fresh,
                )
                .await;
                *req_res_bg.lock() = Some(out);
            });
            rt.run_until_stalled();
            assert!(req_res.lock().is_none());
            // Keep-alive interval = clamp(idle/2 = 10s, 5s..30s) = 10s; timeout = 5s.
            rt.advance(Duration::from_secs(10));
            rt.run_until_stalled();
            assert!(req_res.lock().is_none());
            rt.advance(Duration::from_secs(5));
            rt.run_until_stalled();
            let (err, _, conn_action) = expect_doh_failed(
                req_res
                    .lock()
                    .take()
                    .expect("keep-alive timeout should fail request"),
            );
            assert!(
                matches!(
                    err,
                    DnsError::Http {
                        kind: crate::dns::DnsHttpKind::TimedOut,
                        ref message,
                    } if message.contains("keep-alive")
                ),
                "virtual-clock DoH keep-alive PING timeout must surface keep-alive timeout error, got {err:?}"
            );
            assert!(err.is_timeout());
            assert_eq!(conn_action, H2ConnAction::Evict);
            let _ = ka_stop_tx.send(());
            sh4.trigger();
            rt.run_until_stalled();
        }

        // 5. Fresh inline DoH H2 ambiguous GOAWAY (last_stream_id >= 1) is Terminal
        //    (matching spawned H2), while reused PreSubmitRejected Http2Protocol is Retryable.
        let (c_inl, s_inl) = MemoryDuplex::pair();
        FakeRuntime::spawn_send(async move {
            let mut server = h2::server::handshake(TokioDuplex(s_inl)).await.unwrap();
            if let Some(Ok((_req, _keep_stream_open))) = server.accept().await {
                // Abrupt shutdown after accepting stream 1 sends GOAWAY(last_stream_id = 1,
                // ENHANCE_YOUR_CALM) so stream 1 is ambiguously in-flight (<= last_stream_id).
                server.abrupt_shutdown(h2::Reason::ENHANCE_YOUR_CALM);
                let _ = std::future::poll_fn(|cx| server.poll_closed(cx)).await;
            }
        });
        let inl = rt
            .block_on(handshake_inline_h2::<_, FakeDnsTransport>(c_inl))
            .unwrap();
        let (_, inl_retry, _) = expect_doh_failed(rt.block_on(execute_doh_inline_h2_reusable::<
            _,
            FakeDnsTransport,
        >(
            inl,
            &endpoint,
            &make_query_packet(0x7501, 1),
            ConnReuse::Fresh,
        )));
        assert_eq!(
            inl_retry,
            RetryDisposition::Terminal,
            "fresh inline DoH H2 must not retry ambiguous GOAWAY (last_stream_id >= stream_id)"
        );

        let stale_proto = AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
            scope: crate::error::Http2ErrorScope::Connection,
            reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
            message: "prior stream protocol error".to_owned(),
        });
        let disp_reused_pre = classify_h2_error(
            &stale_proto,
            true,
            H2ConnState::Closed,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(
            (disp_reused_pre.retry, disp_reused_pre.conn),
            (RetryDisposition::Retryable, H2ConnAction::Evict)
        );

        // Remote REFUSED_STREAM is retryable only when `proven_unprocessed` is
        // true (before any 1xx interim response headers); post-1xx resets stay Terminal.
        let refused = AioductError::HttpProtocol(HttpProtocolError::Http2Reset {
            origin: crate::error::PeerOrigin::Remote,
            reason_code: HttpProtocolError::H2_REFUSED_STREAM,
            message: "refused stream".to_owned(),
        });
        let disp_unprocessed = classify_h2_error(
            &refused,
            true,
            H2ConnState::Open,
            ConnReuse::Fresh,
            DohRequestPhase::BeforeHeaders,
        );
        let disp_after_1xx = classify_h2_error(
            &refused,
            false,
            H2ConnState::Open,
            ConnReuse::Fresh,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(
            (disp_unprocessed.retry, disp_unprocessed.conn),
            (RetryDisposition::Retryable, H2ConnAction::Keep)
        );
        assert_eq!(
            (disp_after_1xx.retry, disp_after_1xx.conn),
            (RetryDisposition::Terminal, H2ConnAction::Keep)
        );

        // Short non-zero idle timeout (< 2s) still enables active-stream keep-alive PINGs.
        let short_ka = crate::dns::driver::doh_http::doh_h2_pool_local_settings(
            65_535,
            Duration::from_secs(1),
        );
        assert_eq!(short_ka.keep_alive_interval, Some(Duration::from_secs(5)));
        assert_eq!(short_ka.keep_alive_timeout, Duration::from_secs(5));
        assert!(!short_ka.keep_alive_while_idle);
    });
}

#[test]
fn framed_mux_and_doh_h2_timers_segment_and_survive_host_instant_max() {
    use crate::runtime::time::MAX_SLEEP_SEGMENT;

    // 1. FramedMuxDriver: far-future idle_timeout segments at MAX_SLEEP_SEGMENT
    //    and evicts cleanly at the exact composite deadline.
    FakeRuntime::enter(|rt| {
        let start = FakeRuntime::now();
        let (client, _server) = MemoryDuplex::pair();
        let shutdown = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicBool::new(false));
        let evicted_cb = Arc::clone(&evicted);
        let (handle, driver) = new_framed_mux::<_, FakeDnsTransport, _>(
            client,
            MAX_SLEEP_SEGMENT + Duration::from_secs(30),
            4,
            Arc::clone(&shutdown),
            move |_| evicted_cb.store(true, Ordering::SeqCst),
        );
        FakeRuntime::spawn_send(driver.run());
        rt.run_until_stalled();
        assert!(!evicted.load(Ordering::SeqCst));
        assert!(handle.is_usable());
        assert_eq!(
            rt.clock().next_deadline(),
            Some(start.plus(MAX_SLEEP_SEGMENT))
        );

        rt.advance(MAX_SLEEP_SEGMENT);
        rt.run_until_stalled();
        assert!(
            !evicted.load(Ordering::SeqCst),
            "FramedMuxDriver must not evict prematurely after one MAX_SLEEP_SEGMENT"
        );
        assert!(handle.is_usable());
        assert_eq!(
            rt.clock().next_deadline(),
            Some(start.plus(MAX_SLEEP_SEGMENT + Duration::from_secs(30)))
        );

        rt.advance(Duration::from_secs(30));
        rt.run_until_stalled();
        assert!(evicted.load(Ordering::SeqCst));
        assert!(!handle.is_usable());
        assert_eq!(rt.pending_timers(), 0);
        assert_eq!(rt.pending_tasks(), 0);
    });

    // 2. FramedMuxDriver at `MonoTime::MAX`: idle_timeout parks cleanly with
    //    zero armed timers, still serves live queries, and exits on shutdown.
    FakeRuntime::enter(|rt| {
        rt.advance_to(MonoTime::MAX);
        let (client, server) = MemoryDuplex::pair();
        let shutdown = Arc::new(ShutdownSignal::new());
        let evicted = Arc::new(AtomicUsize::new(0));
        let evicted_cb = Arc::clone(&evicted);
        let (handle, driver) = new_framed_mux::<_, FakeDnsTransport, _>(
            client,
            Duration::from_secs(10),
            4,
            Arc::clone(&shutdown),
            move |_| {
                evicted_cb.fetch_add(1, Ordering::SeqCst);
            },
        );
        FakeRuntime::spawn_send(driver.run());
        rt.run_until_stalled();
        assert_eq!(evicted.load(Ordering::SeqCst), 0);
        assert!(handle.is_usable());
        assert_eq!(rt.pending_timers(), 0);

        let reply_pkt = make_query_packet(0x7901, 1);
        let mut reply_frame = Vec::with_capacity(2 + reply_pkt.len());
        reply_frame.extend_from_slice(&(reply_pkt.len() as u16).to_be_bytes());
        reply_frame.extend_from_slice(&reply_pkt);
        server.push_from_peer(&reply_frame);

        let q = FramedDnsQuery::encode(&make_query_packet(0x7901, 1)).unwrap();
        let outcome = rt.block_on(handle.send_query(q, ConnReuse::Fresh));
        assert!(matches!(outcome, FramedSendOutcome::Reply(pkt) if pkt == reply_pkt));
        assert_eq!(rt.pending_timers(), 0);

        shutdown.trigger();
        rt.run_until_stalled();
        assert_eq!(evicted.load(Ordering::SeqCst), 1);
        assert_eq!(rt.pending_tasks(), 0);
    });

    // 3. Pooled DoH HTTP/2 driver: far-future idle_timeout segmentation +
    //    host Instant::MAX idle_timeout & DOH_H2_DRAIN_GRACE overflow safety.
    #[cfg(feature = "doh")]
    {
        use super::doh::{handshake_pooled_h2, send_doh_h2_request};
        use crate::dns::config::parse_doh_endpoint_url;

        let endpoint = parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap();

        // 3a. Far-future idle_timeout > MAX_SLEEP_SEGMENT segments cleanly.
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let (c_io, s_io) = MemoryDuplex::pair();
            let (stop_tx, stop_rx) = futures_channel::oneshot::channel::<()>();
            FakeRuntime::spawn_send(async move {
                let mut server = h2::server::handshake(TokioDuplex(s_io)).await.unwrap();
                let mut stop_rx = std::pin::pin!(stop_rx);
                let _ = std::future::poll_fn(|cx| {
                    if stop_rx.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(());
                    }
                    let _ = server.poll_accept(cx);
                    Poll::Pending
                })
                .await;
            });

            let sh = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let (handle, driver) = rt
                .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                    c_io,
                    MAX_SLEEP_SEGMENT + Duration::from_secs(30),
                    Arc::clone(&sh),
                    move |_| evicted_cb.store(true, Ordering::SeqCst),
                ))
                .unwrap();
            FakeRuntime::spawn_send(driver);
            rt.run_until_stalled();
            assert!(!evicted.load(Ordering::SeqCst));
            assert!(handle.is_usable());
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(MAX_SLEEP_SEGMENT))
            );

            rt.advance(MAX_SLEEP_SEGMENT);
            rt.run_until_stalled();
            assert!(
                !evicted.load(Ordering::SeqCst),
                "DoH H2 driver must not evict prematurely after one MAX_SLEEP_SEGMENT"
            );
            assert_eq!(
                rt.clock().next_deadline(),
                Some(start.plus(MAX_SLEEP_SEGMENT + Duration::from_secs(30)))
            );

            rt.advance(Duration::from_secs(30));
            rt.run_until_stalled();
            assert!(evicted.load(Ordering::SeqCst));
            assert!(!handle.is_usable());
            let _ = stop_tx.send(());
            rt.run_until_stalled();
            assert_eq!(rt.pending_timers(), 0);
            assert_eq!(rt.pending_tasks(), 0);
        });

        // 3b. At `MonoTime::MAX`: idle_timeout and DOH_H2_DRAIN_GRACE park
        //     cleanly with zero timers, never prematurely drop an in-flight
        //     stream after remote GOAWAY, and exit cleanly when the stream ends.
        FakeRuntime::enter(|rt| {
            rt.advance_to(MonoTime::MAX);
            let (c_io, s_io) = MemoryDuplex::pair();
            let (reply_tx, reply_rx) = futures_channel::oneshot::channel::<()>();
            FakeRuntime::spawn_send(async move {
                let mut server = h2::server::handshake(TokioDuplex(s_io)).await.unwrap();
                if let Some(Ok((_req, mut respond))) = server.accept().await {
                    // Send GOAWAY while stream 1 is still open so the client
                    // driver enters the `!control.is_accepting()` drain branch
                    // at host `Instant::MAX`.
                    server.graceful_shutdown();
                    let mut reply_rx = std::pin::pin!(reply_rx);
                    let _ = std::future::poll_fn(|cx| {
                        let _ = server.poll_accept(cx);
                        if reply_rx.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(());
                        }
                        Poll::Pending
                    })
                    .await;
                    let resp = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(bytes::Bytes::from(make_query_packet(0x7902, 2)), true)
                        .unwrap();
                    let _ = std::future::poll_fn(|cx| server.poll_closed(cx)).await;
                }
            });

            let sh = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicUsize::new(0));
            let evicted_cb = Arc::clone(&evicted);
            let (handle, driver) = rt
                .block_on(handshake_pooled_h2::<_, FakeDnsTransport, _>(
                    c_io,
                    Duration::from_secs(10),
                    Arc::clone(&sh),
                    move |_| {
                        evicted_cb.fetch_add(1, Ordering::SeqCst);
                    },
                ))
                .unwrap();
            FakeRuntime::spawn_send(driver);
            rt.run_until_stalled();
            assert_eq!(evicted.load(Ordering::SeqCst), 0);
            assert!(handle.is_usable());
            assert_eq!(rt.pending_timers(), 0);

            let req_pkt = make_query_packet(0x7902, 2);
            let mut req_fut = std::pin::pin!(send_doh_h2_request::<FakeDnsTransport>(
                &handle,
                &endpoint,
                &req_pkt,
                ConnReuse::Fresh,
            ));
            assert!(rt.poll_until_stalled(req_fut.as_mut()).is_pending());
            // Server sent GOAWAY -> driver evicted handle immediately and armed
            // `DOH_H2_DRAIN_GRACE`, which parks cleanly at host `Instant::MAX`
            // without prematurely killing the in-flight stream.
            assert_eq!(evicted.load(Ordering::SeqCst), 1);
            assert!(!handle.is_usable());
            assert_eq!(rt.pending_timers(), 0);

            // Release the server reply and verify stream completes cleanly and
            // driver exits once the peer closes.
            let _ = reply_tx.send(());
            let reply = expect_doh_reply(rt.block_on(req_fut));
            assert_eq!(reply.packet, req_pkt);
            rt.run_until_stalled();
            assert_eq!(rt.pending_timers(), 0);
            assert_eq!(rt.pending_tasks(), 0);
        });
    }
}

#[test]
fn framed_mux_retire_on_eviction_and_generation_sync_prevents_stale_install() {
    FakeRuntime::enter(|rt| {
        let shutdown = Arc::new(ShutdownSignal::new());
        let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
        let cfg = DnsPoolConfig {
            tcp_idle_timeout: Duration::from_secs(30),
            max_server_buckets: 1,
            ..Default::default()
        };

        // 1. LRU eviction via `install_framed_handle` immediately retires the
        //    evicted FramedMuxDriver without waiting for its 30s idle timeout.
        let k1 = server_key(6401);
        let k2 = server_key(6402);
        let (c1, _s1) = MemoryDuplex::pair();
        let (c2, _s2) = MemoryDuplex::pair();
        let evicted1 = Arc::new(AtomicBool::new(false));
        let evicted1_cb = Arc::clone(&evicted1);
        let (h1, d1) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            c1,
            cfg.tcp_idle_timeout,
            4,
            Arc::clone(&shutdown),
            move |_| evicted1_cb.store(true, Ordering::SeqCst),
        );
        assert_eq!(
            super::install_framed_handle(&bucket, &k1, h1.clone(), 0, cfg),
            super::PoolInstall::Installed
        );
        FakeRuntime::spawn_send(d1.run());
        rt.run_until_stalled();
        assert!(!evicted1.load(Ordering::SeqCst));
        assert!(h1.is_usable());

        let (h2, d2) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            c2,
            cfg.tcp_idle_timeout,
            4,
            Arc::clone(&shutdown),
            |_| {},
        );
        assert_eq!(
            super::install_framed_handle(&bucket, &k2, h2.clone(), 0, cfg),
            super::PoolInstall::Installed
        );
        FakeRuntime::spawn_send(d2.run());
        rt.run_until_stalled();
        assert!(
            !h1.is_usable(),
            "LRU-evicted framed handle must be retired immediately"
        );
        assert!(
            evicted1.load(Ordering::SeqCst),
            "LRU-evicted FramedMuxDriver must exit immediately without waiting for idle_timeout"
        );

        // 2. Topology generation rotation (`retire_for_generation`) immediately
        //    retires pooled handles and rejects stale-generation installs.
        let retired = bucket.lock().retire_for_generation(1);
        assert!(retired.is_some());
        retired.unwrap().retire_and_drop();
        rt.run_until_stalled();
        assert!(!h2.is_usable());
        assert_eq!(rt.pending_tasks(), 0);

        // Stale dial targeting generation 0 must not install into generation 1.
        let (c3, _s3) = MemoryDuplex::pair();
        let (h3, d3) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
            c3,
            cfg.tcp_idle_timeout,
            4,
            Arc::clone(&shutdown),
            |_| {},
        );
        assert_eq!(
            super::install_framed_handle(&bucket, &k2, h3.clone(), 0, cfg),
            super::PoolInstall::Detached,
            "stale-generation handle must be rejected from newer generation bucket"
        );
        drop(d3);

        // 3. Bucket accessors (`async_io_bucket`, and `smol_bucket` when
        //    enabled) must retire lagging buckets even if `pool.generation`
        //    was already bumped ahead of bucket retirement by a racing thread.
        let pool = super::DnsConnPool::new();
        let inline_bucket = pool.async_io_bucket::<()>();
        assert_eq!(inline_bucket.lock().generation, 0);
        // Simulate a concurrent thread having bumped the atomic generation
        // before draining the bucket.
        pool.generation.store(2, Ordering::Release);
        let synced_inline = pool.async_io_bucket::<()>();
        assert_eq!(
            synced_inline.lock().generation,
            2,
            "async_io_bucket must synchronize a lagging bucket to pool.generation"
        );
        #[cfg(feature = "smol")]
        {
            assert_eq!(pool.smol_bucket.lock().generation, 0);
            let synced_smol = pool.smol_bucket();
            assert_eq!(
                synced_smol.bucket.lock().generation,
                2,
                "smol_bucket must synchronize a lagging bucket to pool.generation"
            );
            // Mid-retry generation bump is also observed via `SendBucketHandle::sync_for_checkout`.
            let (c_smol, _s_smol) = MemoryDuplex::pair();
            let (h_smol, d_smol) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                c_smol,
                cfg.tcp_idle_timeout,
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            assert_eq!(
                super::install_framed_handle(&synced_smol, &k1, h_smol.clone(), 2, cfg),
                super::PoolInstall::Installed
            );
            pool.generation.store(4, Ordering::Release);
            let (c_stale, _s_stale) = MemoryDuplex::pair();
            let (h_stale, d_stale) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                c_stale,
                cfg.tcp_idle_timeout,
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            assert_eq!(
                super::install_framed_handle(&synced_smol, &k1, h_stale, 2, cfg),
                super::PoolInstall::Detached
            );
            assert_eq!(synced_smol.bucket.lock().generation, 4);
            assert!(!h_smol.is_usable());
            drop(d_smol);
            drop(d_stale);
        }
        #[cfg(feature = "compio")]
        {
            // Verify CompioBucketHandle syncs on every checkout/install so a
            // cross-thread `sync_generation` update during an in-flight retry
            // or dial immediately retires stale entries and detaches stale
            // generation-0 installs.
            let compio_pool = super::DnsConnPool::new();
            let compio_rt = compio_runtime::Runtime::new().unwrap();
            compio_rt.block_on(async {
                let (_scope, handle) = super::compio_bucket(&compio_pool)
                    .expect("compio_bucket must succeed inside an active Compio runtime");
                assert_eq!(handle.bucket.borrow().generation, 0);
                // Install a generation-0 handle into the Compio bucket.
                let (c_old, _s_old) = MemoryDuplex::pair();
                let (h_old, d_old) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                    c_old,
                    cfg.tcp_idle_timeout,
                    4,
                    Arc::clone(&shutdown),
                    |_| {},
                );
                assert_eq!(
                    super::install_framed_handle(&handle, &k1, h_old.clone(), 0, cfg),
                    super::PoolInstall::Installed
                );
                // Simulate another thread bumping `pool.generation` (0 -> 3)
                // without being able to touch this thread's `COMPIO_POOLS`.
                compio_pool.generation.store(3, Ordering::Release);
                // A stale dial finishing for generation 0 must trigger
                // `sync_for_checkout()`, retire `h_old`, advance bucket to 3,
                // and return `PoolInstall::Detached`.
                let (c_stale, _s_stale) = MemoryDuplex::pair();
                let (h_stale, d_stale) = new_framed_mux::<MemoryDuplex, FakeDnsTransport, _>(
                    c_stale,
                    cfg.tcp_idle_timeout,
                    4,
                    Arc::clone(&shutdown),
                    |_| {},
                );
                assert_eq!(
                    super::install_framed_handle(&handle, &k1, h_stale, 0, cfg),
                    super::PoolInstall::Detached
                );
                assert_eq!(handle.bucket.borrow().generation, 3);
                assert!(
                    !h_old.is_usable(),
                    "cross-thread generation bump must retire existing Compio bucket handle on sync"
                );
                drop(d_old);
                drop(d_stale);
            });
        }
        shutdown.trigger();
    });
}

#[cfg(all(
    feature = "doq",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
mod doq_pool_tests {
    use std::cell::RefCell;
    use std::net::SocketAddr;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use parking_lot::Mutex;
    use quinn_proto::{TransportConfig, VarInt};

    use super::super::doq::{DoqMuxHandle, DoqSendOutcome, connect_doq, new_doq_mux};
    use super::super::sync::ShutdownSignal;
    use super::super::{
        ConnReuse, DnsPoolConfig, DoqServerKey, PoolInstall, PoolInstallSpec, QuicMuxSpawner,
        RetryDisposition, RuntimeBucket, TlsPoolTarget, create_and_install_doq_mux,
        execute_pooled_doq,
    };
    use super::MemoryDuplex;
    use crate::dns::config::{NameServer, NameServerProtocol, ValidatedTlsServerName};
    use crate::dns::driver::doq::exchange_doq_framed;
    use crate::dns::driver::quic::EstablishedDnsQuic;
    use crate::dns::driver::quic::virtual_quic_test::{
        VirtualDoqAction, VirtualServerStats, VirtualUdpFabric, VirtualUdpTransport,
        build_virtual_quic_tls, install_virtual_fabric, run_virtual_doq_server,
    };
    use crate::dns::proto::doq::encode_doq_query_frame;
    use crate::dns::{DnsError, DnsQuicKind};
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
    use crate::runtime::time::MAX_SLEEP_SEGMENT;
    use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

    struct FakeSendDoqSpawner;

    impl QuicMuxSpawner<MemoryDuplex, VirtualUdpTransport, DoqServerKey> for FakeSendDoqSpawner {
        type Bucket = Arc<Mutex<RuntimeBucket<MemoryDuplex>>>;

        fn install_and_spawn(
            &mut self,
            established: EstablishedDnsQuic<VirtualUdpTransport>,
            bucket: &Self::Bucket,
            spec: PoolInstallSpec<'_, DoqServerKey>,
        ) -> (DoqMuxHandle, PoolInstall) {
            let (handle, driver, install) = create_and_install_doq_mux(established, bucket, spec);
            FakeRuntime::spawn_send(driver.run());
            (handle, install)
        }
    }

    struct FakeLocalDoqSpawner;

    impl QuicMuxSpawner<MemoryDuplex, VirtualUdpTransport, DoqServerKey> for FakeLocalDoqSpawner {
        type Bucket = Rc<RefCell<RuntimeBucket<MemoryDuplex>>>;

        fn install_and_spawn(
            &mut self,
            established: EstablishedDnsQuic<VirtualUdpTransport>,
            bucket: &Self::Bucket,
            spec: PoolInstallSpec<'_, DoqServerKey>,
        ) -> (DoqMuxHandle, PoolInstall) {
            let (handle, driver, install) = create_and_install_doq_mux(established, bucket, spec);
            FakeLocalRuntime::spawn_local(driver.run());
            (handle, install)
        }
    }

    /// Build a minimal valid 20-byte RFC 1035 DNS message with Message ID `0`
    /// and a 2-character ASCII hex question label encoding `tag` (`<hex>.`).
    fn make_doq_packet(tag: u8) -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        vec![
            0x00,
            0x00, // Message ID = 0 (RFC 9250 §4.2.1)
            0x01,
            0x00, // RD = 1
            0x00,
            0x01, // QDCOUNT = 1
            0x00,
            0x00, // ANCOUNT = 0
            0x00,
            0x00, // NSCOUNT = 0
            0x00,
            0x00, // ARCOUNT = 0
            0x02,
            HEX[usize::from(tag >> 4)],
            HEX[usize::from(tag & 0x0f)],
            0x00, // Root terminator
            0x00,
            0x01, // QTYPE = A
            0x00,
            0x01, // QCLASS = IN
        ]
    }

    fn doq_packet_tag(payload: &[u8]) -> Option<u8> {
        let hex = std::str::from_utf8(payload.get(13..15)?).ok()?;
        u8::from_str_radix(hex, 16).ok()
    }

    fn framed_doq_query(tag: u8) -> Bytes {
        let pkt = make_doq_packet(tag);
        Bytes::from(encode_doq_query_frame(&pkt).unwrap())
    }

    fn virtual_sni() -> ValidatedTlsServerName {
        let ns = NameServer::doq("127.0.0.1:853".parse().unwrap(), "virtual.doq.test").unwrap();
        match ns.protocol {
            NameServerProtocol::DoQ { tls_server_name } => (*tls_server_name).clone(),
            _ => unreachable!("NameServer::doq always constructs NameServerProtocol::DoQ"),
        }
    }

    #[test]
    fn pooled_doq_coalescing_backpressure_cancellation_and_shutdown_on_fake_runtimes() {
        // 1. Send runtime (`FakeRuntime`): 4 concurrent queries coalesce on 1 QUIC
        //    connection with `max_in_flight_per_conn = 2`, a cancelled stream emits
        //    `STOP_SENDING(DOQ_REQUEST_CANCELLED)`, and `ShutdownSignal` closes with
        //    `CONNECTION_CLOSE(DOQ_NO_ERROR)`.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let client_tls = Arc::new(client_tls);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |payload| {
                    if doq_packet_tag(payload) == Some(0xee) {
                        VirtualDoqAction::HoldForCancel
                    } else {
                        VirtualDoqAction::Echo
                    }
                },
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let config = DnsPoolConfig {
                max_in_flight_per_conn: 2,
                ..DnsPoolConfig::default()
            };
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            type TaggedDoqResult = (u8, Result<Vec<u8>, DnsError>);
            let results: Arc<Mutex<Vec<TaggedDoqResult>>> = Arc::new(Mutex::new(Vec::new()));

            for tag in 1u8..=4 {
                let bucket = Arc::clone(&bucket);
                let shutdown = Arc::clone(&shutdown);
                let sni = sni.clone();
                let tls = Arc::clone(&client_tls);
                let results = Arc::clone(&results);
                FakeRuntime::spawn_send(async move {
                    let res = execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        TlsPoolTarget {
                            server: addr,
                            tls_server_name: &sni,
                            tls_config: &tls,
                        },
                        framed_doq_query(tag),
                        config,
                        &shutdown,
                        FakeSendDoqSpawner,
                    )
                    .await;
                    results.lock().push((tag, res));
                });
            }

            rt.run_until_stalled();
            for _ in 0..10 {
                if results.lock().len() == 4 {
                    break;
                }
                rt.advance_and_drive(Duration::from_millis(10));
            }
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);
            let done = results.lock().clone();
            assert_eq!(done.len(), 4);
            for (tag, res) in done {
                assert_eq!(res.unwrap(), make_doq_packet(tag));
            }

            // Submit a dangling query, wait until the server has received it on an
            // open QUIC stream, then drop its future at block exit -> must emit
            // STOP_SENDING(DOQ_REQUEST_CANCELLED = 0x3) without breaking the pool.
            let queries_before_cancel = stats.queries_received.load(Ordering::SeqCst);
            {
                let mut held_fut =
                    std::pin::pin!(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        TlsPoolTarget {
                            server: addr,
                            tls_server_name: &sni,
                            tls_config: &client_tls,
                        },
                        framed_doq_query(0xee),
                        config,
                        &shutdown,
                        FakeSendDoqSpawner,
                    ));
                assert!(rt.poll_until_stalled(held_fut.as_mut()).is_pending());
                for _ in 0..10 {
                    if stats.queries_received.load(Ordering::SeqCst) > queries_before_cancel {
                        break;
                    }
                    rt.advance_and_drive(Duration::from_millis(10));
                }
                assert!(
                    stats.queries_received.load(Ordering::SeqCst) > queries_before_cancel,
                    "server must receive held query on an open QUIC stream before cancellation"
                );
            }
            rt.run_until_stalled();
            // Follow-up query still reuses the SAME QUIC connection after cancel.
            let follow_up = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    framed_doq_query(9),
                    config,
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap();
            assert_eq!(follow_up, make_doq_packet(9));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);
            assert!(
                stats.has_stop_sending_code(DnsQuicKind::DOQ_REQUEST_CANCELLED),
                "cancelled DoQ query must deliver STOP_SENDING(DOQ_REQUEST_CANCELLED)"
            );

            // Resolver shutdown triggers graceful CONNECTION_CLOSE(DOQ_NO_ERROR).
            shutdown.trigger();
            rt.run_until_stalled();
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "shutdown must flush CONNECTION_CLOSE(DOQ_NO_ERROR)"
            );
        });

        // 2. !Send local runtime (`FakeLocalRuntime`): exercises `Rc<RefCell<RuntimeBucket>>`.
        FakeLocalRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeLocalRuntime::spawn_local(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let bucket = Rc::new(RefCell::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let config = DnsPoolConfig::default();
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();

            for tag in [10u8, 11u8] {
                let reply = rt
                    .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        TlsPoolTarget {
                            server: addr,
                            tls_server_name: &sni,
                            tls_config: &client_tls,
                        },
                        framed_doq_query(tag),
                        config,
                        &shutdown,
                        FakeLocalDoqSpawner,
                    ))
                    .unwrap();
                assert_eq!(reply, make_doq_packet(tag));
            }
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);
            shutdown.trigger();
            rt.run_until_stalled();
            assert!(stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR));
        });
    }

    #[test]
    fn pooled_doq_respects_negotiated_server_idle_timeout_and_lru_retirement() {
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            // Server advertises 5s max_idle_timeout while client config wants 30s.
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(5)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let config = DnsPoolConfig {
                encrypted_idle_timeout: Duration::from_secs(30),
                max_server_buckets: 1,
                ..DnsPoolConfig::default()
            };
            let addr1: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let addr2: SocketAddr = "127.0.0.1:8853".parse().unwrap();
            let sni = virtual_sni();

            let r1 = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr1,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    framed_doq_query(1),
                    config,
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap();
            assert_eq!(r1, make_doq_packet(1));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // Advance 4.5s: still well below client's 30s timeout, but past
            // server's usable idle window (5s - 1s = 4s)! RFC 9250 §4.4 requires
            // opening a fresh connection and retiring the stale one.
            rt.advance_and_drive(Duration::from_millis(4_500));
            let r2 = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr1,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    framed_doq_query(2),
                    config,
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap();
            assert_eq!(r2, make_doq_packet(2));
            //= references/rfc/rfc9250.txt#section-4.4
            //= type=test
            //# When a client prepares to send a new DNS query to the server, it
            //# SHOULD check whether the idle time is sufficiently lower than the
            //# idle timer.  If it is, the client SHOULD send the DNS query over the
            //# existing connection.  If not, the client SHOULD establish a new
            //# connection and send the query over that connection.
            assert_eq!(
                stats.accepted_connections.load(Ordering::SeqCst),
                2,
                "must open a fresh DoQ connection when approaching server's negotiated max_idle_timeout"
            );
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "expired DoQ connection must be retired gracefully with DOQ_NO_ERROR"
            );

            // LRU eviction (`max_server_buckets = 1`): dialing `addr2` evicts
            // and retires `addr1`'s connection immediately.
            stats.clear_close_codes();
            let r3 = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr2,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    framed_doq_query(3),
                    config,
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap();
            assert_eq!(r3, make_doq_packet(3));
            rt.run_until_stalled();
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "LRU-evicted DoQ connection must immediately retire with DOQ_NO_ERROR"
            );

            // Submitting to a retired handle before the driver closes must
            // immediately reject as Retryable (never enqueuing onto a retiring
            // connection and never terminally failing an unsent Fresh query).
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr1,
                    &sni,
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (retired_handle, retired_driver) = new_doq_mux(
                est,
                Duration::from_secs(30),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            retired_handle.retire();
            for reuse in [ConnReuse::Fresh, ConnReuse::Reused] {
                match rt.block_on(retired_handle.send_query(framed_doq_query(77), reuse)) {
                    DoqSendOutcome::Failed { error, retry } => {
                        assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                        assert_eq!(retry, RetryDisposition::Retryable);
                    }
                    DoqSendOutcome::Reply(_) => {
                        panic!("retired DoqMuxHandle must reject newly submitted queries");
                    }
                }
            }
            assert_eq!(
                retired_handle.pending_cancellations_len(),
                0,
                "rejected send_query on retiring handle must not enqueue phantom cancellations"
            );
            drop(retired_driver);

            shutdown.trigger();
            rt.run_until_stalled();
        });
    }

    #[test]
    fn pooled_doq_consecutive_stream_resets_and_rfc9250_unexpected_reset_code() {
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |payload| match doq_packet_tag(payload) {
                    // Tag 0x20: server sends RESET_STREAM(DOQ_PROTOCOL_ERROR = 0x2).
                    // RFC 9250 §4.3.4: unexpected code on RESET_STREAM must be treated
                    // like DOQ_UNSPECIFIED_ERROR (abandon only that stream, do NOT
                    // abort connection with DOQ_PROTOCOL_ERROR!).
                    Some(0x20) => VirtualDoqAction::ResetStream(DnsQuicKind::DOQ_PROTOCOL_ERROR),
                    Some(0x21) => VirtualDoqAction::ResetStream(DnsQuicKind::DOQ_INTERNAL_ERROR),
                    _ => VirtualDoqAction::Echo,
                },
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let config = DnsPoolConfig::default();
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();

            // 1. First reset carries DOQ_PROTOCOL_ERROR on RESET_STREAM -> single-stream
            //    abandonment, connection stays alive on conn #1!
            let err0 = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    framed_doq_query(0x20),
                    config,
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap_err();
            //= references/rfc/rfc9250.txt#section-4.3.4
            //= type=test
            //# Because new error codes can be defined without negotiation, use of an
            //# error code in an unexpected context or receipt of an unknown error
            //# code MUST be treated as equivalent to DOQ_UNSPECIFIED_ERROR.
            assert_eq!(
                err0.quic_kind(),
                Some(DnsQuicKind::StreamReset {
                    code: DnsQuicKind::DOQ_PROTOCOL_ERROR,
                })
            );
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);
            assert!(
                !stats.has_close_code(DnsQuicKind::DOQ_PROTOCOL_ERROR),
                "RFC 9250 §4.3.4: RESET_STREAM(DOQ_PROTOCOL_ERROR) must not abort the connection"
            );

            // 2. Seven more consecutive RESET_STREAMs hit MAX_CONSECUTIVE_QUIC_STREAM_RESETS (8)
            //    and trigger graceful close + eviction.
            for _ in 0..7 {
                let err = rt
                    .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        TlsPoolTarget {
                            server: addr,
                            tls_server_name: &sni,
                            tls_config: &client_tls,
                        },
                        framed_doq_query(0x21),
                        config,
                        &shutdown,
                        FakeSendDoqSpawner,
                    ))
                    .unwrap_err();
                assert_eq!(
                    err.quic_kind(),
                    Some(DnsQuicKind::StreamReset {
                        code: DnsQuicKind::DOQ_INTERNAL_ERROR,
                    })
                );
            }
            rt.run_until_stalled();
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "reaching MAX_CONSECUTIVE_QUIC_STREAM_RESETS must gracefully close connection"
            );

            // 3. Subsequent healthy query opens connection #2 and succeeds.
            let ok = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    framed_doq_query(0x05),
                    config,
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap();
            assert_eq!(ok, make_doq_packet(0x05));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 2);
            // 4. Inline DoQ exchange (`exchange_doq_framed`) on stream-only RESET_STREAM
            //    must explicitly close its still-open QUIC connection with DOQ_NO_ERROR.
            stats.clear_close_codes();
            let inline_reset = rt
                .block_on(exchange_doq_framed::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    framed_doq_query(0x21),
                    &client_tls,
                ))
                .unwrap_err();
            assert_eq!(
                inline_reset.quic_kind(),
                Some(DnsQuicKind::StreamReset {
                    code: DnsQuicKind::DOQ_INTERNAL_ERROR,
                })
            );
            rt.run_until_stalled();
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "inline DoQ exchange must send CONNECTION_CLOSE(DOQ_NO_ERROR) after stream-only reset"
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });
    }

    #[test]
    fn doq_outstanding_query_close_and_early_server_reply_send_cleanup() {
        // 1. RFC 9250 §4.4: closing while queries are actively outstanding
        //    (both pooled shutdown and inline cancellation) explicitly sends
        //    `CONNECTION_CLOSE(DOQ_NO_ERROR)`.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let client_tls = Arc::new(client_tls);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::HoldForCancel,
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();

            // 1a. Pooled driver shut down while a query is actively in flight.
            let in_flight_res = Arc::new(Mutex::new(None));
            {
                let bucket = Arc::clone(&bucket);
                let shutdown = Arc::clone(&shutdown);
                let tls = Arc::clone(&client_tls);
                let sni = sni.clone();
                let slot = Arc::clone(&in_flight_res);
                FakeRuntime::spawn_send(async move {
                    let res = execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        TlsPoolTarget {
                            server: addr,
                            tls_server_name: &sni,
                            tls_config: &tls,
                        },
                        framed_doq_query(0x61),
                        DnsPoolConfig::default(),
                        &shutdown,
                        FakeSendDoqSpawner,
                    )
                    .await;
                    *slot.lock() = Some(res);
                });
            }
            rt.run_until_stalled();
            assert_eq!(stats.queries_received.load(Ordering::SeqCst), 1);
            assert!(in_flight_res.lock().is_none());

            shutdown.trigger();
            rt.run_until_stalled();
            assert!(
                in_flight_res
                    .lock()
                    .take()
                    .expect("in-flight query must fail on shutdown")
                    .is_err()
            );
            //= references/rfc/rfc9250.txt#section-4.4
            //= type=test
            //# A client that has outstanding queries SHOULD close
            //# the connection explicitly using QUIC's CONNECTION_CLOSE mechanism and
            //# the DoQ error code DOQ_NO_ERROR.
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "pooled DoQ shutdown with an outstanding query must send CONNECTION_CLOSE(DOQ_NO_ERROR)"
            );

            // 1b. Inline `exchange_doq_framed` future dropped while a query is
            //     actively outstanding triggers `CloseOnDropQuic` -> `DOQ_NO_ERROR`.
            stats.clear_close_codes();
            {
                let mut inline_fut = std::pin::pin!(exchange_doq_framed::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    framed_doq_query(0x62),
                    &client_tls,
                ));
                assert!(
                    rt.block_on(super::poll_once(inline_fut.as_mut()))
                        .is_pending()
                );
                rt.run_until_stalled();
                assert!(
                    rt.block_on(super::poll_once(inline_fut.as_mut()))
                        .is_pending()
                );
                rt.run_until_stalled();
                assert_eq!(stats.queries_received.load(Ordering::SeqCst), 2);
            }
            rt.run_until_stalled();
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "dropping an in-flight inline DoQ exchange must send CONNECTION_CLOSE(DOQ_NO_ERROR)"
            );
        });

        // 2. RFC 9250 §§4.2, 4.3.1, 4.3.3: when a server replies early with FIN
        //    while the client's send half is still flow-control blocked,
        //    `PooledDoqHandler` must reset the unfinished send half with
        //    `RESET_STREAM(DOQ_NO_ERROR)` instead of leaking a half-open stream,
        //    and keep the pooled connection healthy for subsequent queries.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, mut server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            transport.keep_alive_interval(None);
            transport.stream_receive_window(VarInt::from_u32(32));
            server_cfg.transport_config(Arc::new(transport));

            let stats = Arc::new(VirtualServerStats::default());
            stats.set_early_reply_once(framed_doq_query(0x77).to_vec());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();

            // Build a valid > 32-byte RFC 1035 DNS query (63-byte label = 81 bytes)
            // so the 32-byte server stream receive window blocks `DoqStreamWriter`.
            let mut large_query = vec![
                0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 63,
            ];
            large_query.extend(std::iter::repeat_n(b'a', 63));
            large_query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
            let large_framed = Bytes::from(encode_doq_query_frame(&large_query).unwrap());

            let early_reply = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    large_framed,
                    DnsPoolConfig::default(),
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap();
            assert_eq!(early_reply, make_doq_packet(0x77));
            rt.run_until_stalled();
            assert!(
                stats.has_client_reset_code(DnsQuicKind::DOQ_NO_ERROR),
                "client must reset unfinished flow-control-blocked send stream with DOQ_NO_ERROR after early server reply"
            );

            // Subsequent small query (22 framed bytes <= 32-byte window) reuses conn #1 cleanly.
            let next_reply = rt
                .block_on(execute_pooled_doq::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    TlsPoolTarget {
                        server: addr,
                        tls_server_name: &sni,
                        tls_config: &client_tls,
                    },
                    framed_doq_query(0x44),
                    DnsPoolConfig::default(),
                    &shutdown,
                    FakeSendDoqSpawner,
                ))
                .unwrap();
            assert_eq!(next_reply, make_doq_packet(0x44));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            shutdown.trigger();
            rt.run_until_stalled();
        });
    }

    #[test]
    fn pooled_doq_driver_cancellation_segmentation_and_stream_credit_exhaustion() {
        // 1. Cancelling `DoqMuxDriver::run` while an active stream is in flight
        //    and an unsent `ConnReuse::Fresh` query sits in `handler.deferred`:
        //    - Active stream is abandoned (RFC 9250 §4.4)
        //    - Unsent `deferred` Fresh query gets `RetryDisposition::Retryable`
        //      (never terminally failed!)
        //    - `on_evict` fires and `CloseOnDropQuic` flushes `DOQ_NO_ERROR`.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::HoldForCancel,
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle, driver) = new_doq_mux(
                est,
                Duration::from_secs(30),
                1, // max_in_flight = 1 -> 2nd query stays in `handler.deferred`
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );

            let active_out = Arc::new(Mutex::new(None));
            let deferred_out = Arc::new(Mutex::new(None));
            {
                let h = handle.clone();
                let slot = Arc::clone(&active_out);
                FakeRuntime::spawn_send(async move {
                    *slot.lock() =
                        Some(h.send_query(framed_doq_query(0x81), ConnReuse::Fresh).await);
                });
            }
            {
                let h = handle.clone();
                let slot = Arc::clone(&deferred_out);
                FakeRuntime::spawn_send(async move {
                    *slot.lock() =
                        Some(h.send_query(framed_doq_query(0x82), ConnReuse::Fresh).await);
                });
            }

            {
                let mut driver_fut = std::pin::pin!(driver.run());
                assert!(rt.poll_until_stalled(driver_fut.as_mut()).is_pending());
                assert_eq!(stats.queries_received.load(Ordering::SeqCst), 1);
                assert!(active_out.lock().is_none());
                assert!(deferred_out.lock().is_none());
                // Drop `driver_fut` directly here (simulating runtime task cancel).
            }
            rt.run_until_stalled();

            assert!(evicted.load(Ordering::SeqCst));
            //= references/rfc/rfc9250.txt#section-4.4
            //= type=test
            //# If a connection fails, all the
            //# in-progress transactions on that connection MUST be abandoned.
            match active_out
                .lock()
                .take()
                .expect("active query must complete")
            {
                DoqSendOutcome::Failed { error, retry } => {
                    assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                    assert_eq!(retry, RetryDisposition::Terminal);
                }
                DoqSendOutcome::Reply(_) => panic!("active query must be abandoned on cancel"),
            }
            match deferred_out
                .lock()
                .take()
                .expect("deferred Fresh query must complete")
            {
                DoqSendOutcome::Failed { error, retry } => {
                    assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                    assert_eq!(
                        retry,
                        RetryDisposition::Retryable,
                        "unsent deferred Fresh query must stay Retryable when driver is cancelled"
                    );
                }
                DoqSendOutcome::Reply(_) => panic!("deferred query must fail cleanly on cancel"),
            }
            assert!(
                stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR),
                "cancelled driver must flush CONNECTION_CLOSE(DOQ_NO_ERROR)"
            );
        });

        // 2. `DoqMuxDriver` `SleepUntilMono` idle timeout segments cleanly across
        //    `MAX_SLEEP_SEGMENT` without premature eviction.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            // Server disables peer idle timeout so local `MAX_SLEEP_SEGMENT + 30s` governs.
            let (client_tls, server_cfg) = build_virtual_quic_tls(None, &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            let idle_target = MAX_SLEEP_SEGMENT + Duration::from_secs(30);
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls,
                    idle_target,
                ))
                .unwrap();
            let (handle, driver) =
                new_doq_mux(est, idle_target, 4, Arc::clone(&shutdown), move |_| {
                    evicted_cb.store(true, Ordering::SeqCst)
                });
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();
            assert!(!evicted.load(Ordering::SeqCst));
            assert!(handle.is_usable(FakeRuntime::now()));

            // Advance by exactly MAX_SLEEP_SEGMENT (24 days): must segment
            // cleanly without premature eviction!
            rt.advance_and_drive(MAX_SLEEP_SEGMENT);
            assert!(
                !evicted.load(Ordering::SeqCst),
                "DoqMuxDriver must not evict prematurely after one MAX_SLEEP_SEGMENT"
            );
            // Advance by the remaining 30s: driver retires and evicts cleanly.
            rt.advance_and_drive(Duration::from_secs(30));
            assert!(
                evicted.load(Ordering::SeqCst),
                "DoqMuxDriver must evict cleanly once composite idle deadline elapses"
            );
            assert!(!handle.is_usable(FakeRuntime::now()));
        });

        // 3. RFC 9250 §5.8 stream-credit exhaustion: when a server advertises
        //    `max_concurrent_bidi_streams = 0` (no stream credit), `handle.is_usable`
        //    flips to `false` immediately so new callers dial fresh, and cancelling
        //    the stalled query retires and evicts the exhausted connection.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, mut server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            transport.keep_alive_interval(None);
            transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
            server_cfg.transport_config(Arc::new(transport));

            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle, driver) = new_doq_mux(
                est,
                Duration::from_secs(30),
                4,
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();
            assert!(handle.is_usable(FakeRuntime::now()));

            {
                let mut stalled_fut =
                    std::pin::pin!(handle.send_query(framed_doq_query(0x91), ConnReuse::Fresh));
                assert!(rt.poll_until_stalled(stalled_fut.as_mut()).is_pending());
                assert!(
                    !handle.is_usable(FakeRuntime::now()),
                    "stream-credit-exhausted handle with zero active streams must immediately become unusable"
                );
                // Concurrent `send_query` racing on the exhausted handle MUST
                // immediately reject as `Retryable` without queuing or adding
                // phantom cancellations.
                match rt.block_on(handle.send_query(framed_doq_query(0x92), ConnReuse::Fresh)) {
                    DoqSendOutcome::Failed { error, retry } => {
                        assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                        assert_eq!(retry, RetryDisposition::Retryable);
                    }
                    DoqSendOutcome::Reply(_) => {
                        panic!("send_query on exhausted handle must fail fast as Retryable")
                    }
                }
                assert_eq!(handle.pending_cancellations_len(), 0);
            }
            // Dropping the stalled query cancels it -> driver immediately retires & evicts.
            rt.run_until_stalled();
            assert!(
                evicted.load(Ordering::SeqCst),
                "exhausted DoQ driver must retire immediately once stalled query is cancelled"
            );
            assert!(stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR));
        });

        // 4. Retiring an exhausted driver while a deferred query is still waiting
        //    immediately releases that deferred query as `Retryable` without
        //    waiting for `idle_timeout`, AND cancelling an active stream after
        //    `idle_timeout` since admission still transmits `STOP_SENDING`
        //    without prematurely tearing down a healthy pooled connection.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, mut server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            transport.keep_alive_interval(None);
            transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
            server_cfg.transport_config(Arc::new(transport));

            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |_| VirtualDoqAction::Echo,
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle, driver) = new_doq_mux(
                est,
                Duration::from_secs(30),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();

            let deferred_res = Arc::new(Mutex::new(None));
            {
                let h = handle.clone();
                let slot = Arc::clone(&deferred_res);
                FakeRuntime::spawn_send(async move {
                    *slot.lock() =
                        Some(h.send_query(framed_doq_query(0x93), ConnReuse::Fresh).await);
                });
            }
            rt.run_until_stalled();
            assert!(!handle.is_usable(FakeRuntime::now()));
            assert!(deferred_res.lock().is_none());

            // Eviction/retirement immediately unblocks the stalled deferred query.
            handle.retire();
            rt.run_until_stalled();
            match deferred_res
                .lock()
                .take()
                .expect("retiring an exhausted driver must immediately release deferred queries")
            {
                DoqSendOutcome::Failed { error, retry } => {
                    assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                    assert_eq!(retry, RetryDisposition::Retryable);
                }
                DoqSendOutcome::Reply(_) => panic!("expected Retryable Closed on retired driver"),
            }
        });

        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            // QUIC server idle timeout is 30s while local pool idle_timeout is 4s.
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |payload| {
                    if doq_packet_tag(payload) == Some(0xee) {
                        VirtualDoqAction::HoldForCancel
                    } else {
                        VirtualDoqAction::Echo
                    }
                },
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle, driver) = new_doq_mux(
                est,
                Duration::from_secs(4),
                4,
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();

            // Hold an active query for 5s (> 4s pool idle_timeout), then cancel it.
            {
                let mut held =
                    std::pin::pin!(handle.send_query(framed_doq_query(0xee), ConnReuse::Fresh));
                assert!(rt.poll_until_stalled(held.as_mut()).is_pending());
                assert_eq!(stats.queries_received.load(Ordering::SeqCst), 1);
                rt.advance_and_drive(Duration::from_secs(5));
            }
            rt.run_until_stalled();
            assert!(
                !evicted.load(Ordering::SeqCst),
                "cancelling a long-running active stream must not immediately tear down the pooled connection"
            );
            assert!(
                stats.has_stop_sending_code(DnsQuicKind::DOQ_REQUEST_CANCELLED),
                "STOP_SENDING(DOQ_REQUEST_CANCELLED) must be transmitted before any idle teardown"
            );
            // Follow-up query still reuses the SAME healthy pooled connection.
            match rt.block_on(handle.send_query(framed_doq_query(0x94), ConnReuse::Reused)) {
                DoqSendOutcome::Reply(pkt) => assert_eq!(pkt, make_doq_packet(0x94)),
                DoqSendOutcome::Failed { error, .. } => {
                    panic!("healthy pooled connection must serve follow-up query, got {error:?}")
                }
            }
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 5. Retiring a connection with an active stream and a queued deferred
        //    query MUST immediately release the unsent deferred query as
        //    `Retryable` without opening a new stream on the retiring
        //    connection, while allowing the active stream to finish cleanly.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                |payload| {
                    if doq_packet_tag(payload) == Some(0xee) {
                        VirtualDoqAction::HoldForCancel
                    } else {
                        VirtualDoqAction::Echo
                    }
                },
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle, driver) = new_doq_mux(
                est,
                Duration::from_secs(30),
                1,
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();

            let deferred_res = Arc::new(Mutex::new(None));
            {
                // Fill the sole `max_in_flight = 1` slot with an active query.
                let mut active_fut =
                    std::pin::pin!(handle.send_query(framed_doq_query(0xee), ConnReuse::Fresh));
                assert!(rt.poll_until_stalled(active_fut.as_mut()).is_pending());
                assert_eq!(stats.queries_received.load(Ordering::SeqCst), 1);

                // Queue a second query into `deferred`.
                let h = handle.clone();
                let slot = Arc::clone(&deferred_res);
                FakeRuntime::spawn_send(async move {
                    *slot.lock() =
                        Some(h.send_query(framed_doq_query(0x95), ConnReuse::Fresh).await);
                });
                rt.run_until_stalled();
                assert!(deferred_res.lock().is_none());

                // Retire while Stream 0 is still active: unsent deferred query
                // MUST be released immediately as Retryable, Stream 0 stays
                // active, and NO second stream is ever admitted.
                handle.retire();
                rt.run_until_stalled();
                assert!(!evicted.load(Ordering::SeqCst));
                match deferred_res
                    .lock()
                    .take()
                    .expect("retiring driver must immediately release unsent deferred query")
                {
                    DoqSendOutcome::Failed { error, retry } => {
                        assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                        assert_eq!(retry, RetryDisposition::Retryable);
                    }
                    DoqSendOutcome::Reply(_) => {
                        panic!("retired driver must never admit unsent deferred queries")
                    }
                }
                assert_eq!(
                    stats.queries_received.load(Ordering::SeqCst),
                    1,
                    "retired driver must not open a new stream for deferred queries"
                );
            }
            // Once the active stream finishes/cancels, driver retires cleanly.
            rt.run_until_stalled();
            assert!(evicted.load(Ordering::SeqCst));
            assert_eq!(stats.queries_received.load(Ordering::SeqCst), 1);
            assert!(stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR));
        });
    }

    #[test]
    fn doq_consecutive_resets_retire_gracefully_without_killing_sibling_and_protocol_violation_fails_fresh_terminal()
     {
        FakeRuntime::enter(|rt| {
            // 1. 8th consecutive RESET_STREAM retires the DoQ connection cleanly
            //    without killing a healthy concurrent `ConnReuse::Fresh` sibling.
            let fabric = VirtualUdpFabric::new();
            let _guard = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let stats = Arc::new(VirtualServerStats::default());

            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric.clone(),
                server_cfg,
                Arc::clone(&stats),
                |payload| match doq_packet_tag(payload) {
                    Some(0x71) => VirtualDoqAction::ResetStream(DnsQuicKind::DOQ_UNSPECIFIED_ERROR),
                    Some(0x72) => VirtualDoqAction::HoldUntilReleased,
                    _ => VirtualDoqAction::Echo,
                },
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
            let sni = virtual_sni();
            let est = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle, driver) = new_doq_mux(
                est,
                Duration::from_secs(30),
                16,
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();

            // Start one healthy concurrent `ConnReuse::Fresh` sibling stream first.
            let sibling_res = Arc::new(Mutex::new(None));
            let sibling_bg = Arc::clone(&sibling_res);
            let h_sib = handle.clone();
            FakeRuntime::spawn_send(async move {
                *sibling_bg.lock() = Some(
                    h_sib
                        .send_query(framed_doq_query(0x72), ConnReuse::Fresh)
                        .await,
                );
            });
            rt.run_until_stalled();
            assert!(sibling_res.lock().is_none());

            // Trigger 8 consecutive RESET_STREAMs on sibling queries.
            for _ in 0..8 {
                match rt.block_on(handle.send_query(framed_doq_query(0x71), ConnReuse::Reused)) {
                    DoqSendOutcome::Failed { error, .. } => {
                        assert_eq!(
                            error.quic_kind(),
                            Some(DnsQuicKind::StreamReset {
                                code: DnsQuicKind::DOQ_UNSPECIFIED_ERROR,
                            })
                        );
                    }
                    DoqSendOutcome::Reply(_) => panic!("expected stream reset"),
                }
            }
            assert!(
                !handle.is_usable(FakeRuntime::now()),
                "8th consecutive reset must mark DoQ handle retiring immediately"
            );
            assert!(
                sibling_res.lock().is_none(),
                "retiring after 8 resets must NOT kill healthy concurrent sibling stream"
            );

            // Release the sibling stream -> finishes cleanly and driver then closes with DOQ_NO_ERROR.
            stats.release_held_doq();
            fabric.wake_server();
            rt.run_until_stalled();
            match sibling_res
                .lock()
                .take()
                .expect("sibling stream must complete cleanly")
            {
                DoqSendOutcome::Reply(pkt) => assert_eq!(pkt, make_doq_packet(0x72)),
                DoqSendOutcome::Failed { error, .. } => {
                    panic!("healthy sibling must not fail on reset retirement: {error:?}")
                }
            }
            assert!(evicted.load(Ordering::SeqCst));
            assert!(stats.has_close_code(DnsQuicKind::DOQ_NO_ERROR));

            // 2. Protocol violation (malformed zero-length DoQ frame per RFC 9250 §4.3.3)
            //    while a `ConnReuse::Fresh` query is deferred must flush
            //    `CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR)` AND fail the unsent
            //    `Fresh` query as `RetryDisposition::Terminal` (not re-dialing).
            let fabric2 = VirtualUdpFabric::new();
            let _guard2 = install_virtual_fabric(fabric2.clone());
            let (client_tls2, server_cfg2) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"doq"]);
            let stats2 = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doq_server(
                fabric2,
                server_cfg2,
                Arc::clone(&stats2),
                |payload| match doq_packet_tag(payload) {
                    Some(0x73) => VirtualDoqAction::SendMalformedFrame,
                    _ => VirtualDoqAction::Echo,
                },
            ));
            let shutdown2 = Arc::new(ShutdownSignal::new());
            let est2 = rt
                .block_on(connect_doq::<VirtualUdpTransport>(
                    addr,
                    &sni,
                    &client_tls2,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle2, driver2) = new_doq_mux(
                est2,
                Duration::from_secs(30),
                1,
                Arc::clone(&shutdown2),
                |_| {},
            );
            FakeRuntime::spawn_send(driver2.run());
            rt.run_until_stalled();

            // Submit stream 0 (server sends malformed DoQ frame -> protocol violation) + queued Fresh stream 1.
            let q0_res = Arc::new(Mutex::new(None));
            let q0_bg = Arc::clone(&q0_res);
            let h0 = handle2.clone();
            FakeRuntime::spawn_send(async move {
                *q0_bg.lock() = Some(
                    h0.send_query(framed_doq_query(0x73), ConnReuse::Fresh)
                        .await,
                );
            });
            let q1_res = Arc::new(Mutex::new(None));
            let q1_bg = Arc::clone(&q1_res);
            let h1 = handle2.clone();
            FakeRuntime::spawn_send(async move {
                *q1_bg.lock() = Some(
                    h1.send_query(framed_doq_query(0x74), ConnReuse::Fresh)
                        .await,
                );
            });
            rt.run_until_stalled();

            match q1_res
                .lock()
                .take()
                .expect("deferred Fresh query must complete on ProtocolViolation")
            {
                DoqSendOutcome::Failed { error, retry } => {
                    assert_eq!(error.quic_kind(), Some(DnsQuicKind::Protocol));
                    assert_eq!(
                        retry,
                        RetryDisposition::Terminal,
                        "unsent Fresh query must fail Terminal on fatal DoQ protocol violation"
                    );
                }
                DoqSendOutcome::Reply(_) => panic!("expected protocol violation failure"),
            }
            assert!(
                stats2.has_close_code(DnsQuicKind::DOQ_PROTOCOL_ERROR),
                "ProtocolViolation must flush CONNECTION_CLOSE(DOQ_PROTOCOL_ERROR) before waking callers"
            );
        });
    }
}

#[cfg(all(
    feature = "doh3",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
mod doh3_pool_tests {
    use std::cell::RefCell;
    use std::net::SocketAddr;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use parking_lot::Mutex;
    use quinn_proto::{TransportConfig, TransportErrorCode, VarInt};

    use super::super::doh3::{Doh3MuxHandle, Doh3SendOutcome, connect_doh3, new_doh3_mux};
    use super::super::sync::ShutdownSignal;
    use super::super::{
        ConnReuse, DnsPoolConfig, Doh3PoolTarget, Doh3ServerKey, PoolInstall, PoolInstallSpec,
        QuicMuxSpawner, RetryDisposition, RuntimeBucket, create_and_install_doh3_mux,
        execute_pooled_doh3,
    };
    use super::MemoryDuplex;
    use crate::dns::config::{ValidatedDohEndpoint, parse_doh_endpoint_url};
    use crate::dns::driver::doh3::{doh3_transport_config, exchange_doh3};
    use crate::dns::driver::quic::virtual_quic_test::{
        VirtualDoh3Action, VirtualDoh3ServerOptions, VirtualServerStats, VirtualUdpFabric,
        VirtualUdpTransport, build_virtual_quic_tls, install_virtual_fabric,
        run_virtual_doh3_server,
    };
    use crate::dns::driver::quic::{
        EstablishedDnsQuic, TLS_ALERT_NO_APPLICATION_PROTOCOL, build_dns_quic_client_config,
        connect_dns_quic,
    };
    use crate::dns::{DnsHttpKind, DnsQuicKind, DnsTlsKind};
    use crate::h3_proto::error::H3ErrorCode;
    use crate::runtime::fake::{FakeLocalRuntime, FakeRuntime};
    use crate::runtime::time::MAX_SLEEP_SEGMENT;
    use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

    struct FakeSendDoh3Spawner;

    impl QuicMuxSpawner<MemoryDuplex, VirtualUdpTransport, Doh3ServerKey> for FakeSendDoh3Spawner {
        type Bucket = Arc<Mutex<RuntimeBucket<MemoryDuplex>>>;

        fn install_and_spawn(
            &mut self,
            established: EstablishedDnsQuic<VirtualUdpTransport>,
            bucket: &Self::Bucket,
            spec: PoolInstallSpec<'_, Doh3ServerKey>,
        ) -> (Doh3MuxHandle, PoolInstall) {
            let (handle, driver, install) = create_and_install_doh3_mux(established, bucket, spec);
            FakeRuntime::spawn_send(driver.run());
            (handle, install)
        }
    }

    struct FakeLocalDoh3Spawner;

    impl QuicMuxSpawner<MemoryDuplex, VirtualUdpTransport, Doh3ServerKey> for FakeLocalDoh3Spawner {
        type Bucket = Rc<RefCell<RuntimeBucket<MemoryDuplex>>>;

        fn install_and_spawn(
            &mut self,
            established: EstablishedDnsQuic<VirtualUdpTransport>,
            bucket: &Self::Bucket,
            spec: PoolInstallSpec<'_, Doh3ServerKey>,
        ) -> (Doh3MuxHandle, PoolInstall) {
            let (handle, driver, install) = create_and_install_doh3_mux(established, bucket, spec);
            FakeLocalRuntime::spawn_local(driver.run());
            (handle, install)
        }
    }

    fn make_doh3_packet(tag: u8) -> Vec<u8> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        vec![
            0x00,
            0x00, // Message ID = 0 (RFC 8484 §4.1)
            0x01,
            0x00, // RD = 1
            0x00,
            0x01, // QDCOUNT = 1
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x02,
            HEX[usize::from(tag >> 4)],
            HEX[usize::from(tag & 0x0f)],
            0x00,
            0x00,
            0x01, // QTYPE = A
            0x00,
            0x01, // QCLASS = IN
        ]
    }

    fn doh3_packet_tag(payload: &[u8]) -> Option<u8> {
        let hex = std::str::from_utf8(payload.get(13..15)?).ok()?;
        u8::from_str_radix(hex, 16).ok()
    }

    fn virtual_doh3_endpoint() -> Arc<ValidatedDohEndpoint> {
        Arc::new(parse_doh_endpoint_url("https://virtual.doh3.test/dns-query").unwrap())
    }

    #[test]
    fn pooled_and_inline_doh3_coalescing_grease_cancellation_and_shutdown_on_fake_runtimes() {
        // 1. Send runtime (`FakeRuntime`): 4 concurrent queries coalesce on 1
        //    QUIC + H3 connection with `max_in_flight_per_conn = 2`, tolerating
        //    GREASE uni streams, GREASE control frames, 1xx interim headers,
        //    Set-Cookie (ignored), and Age propagation; stream cancellation
        //    emits `STOP_SENDING(H3_REQUEST_CANCELLED)`; shutdown sends `H3_NO_ERROR`.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            // Also verify PTO recovery on lost Client Initial datagram under doh3.
            fabric.drop_next_client_packets(1);
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let client_tls = Arc::new(client_tls);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions {
                    send_grease_uni_stream: true,
                    send_grease_control_frame: true,
                    ..VirtualDoh3ServerOptions::default()
                },
                None,
                |_sid, payload| {
                    if doh3_packet_tag(payload) == Some(0xee) {
                        VirtualDoh3Action::HoldForCancel
                    } else {
                        VirtualDoh3Action::Echo {
                            age: Some(17),
                            send_1xx: true,
                            send_set_cookie: true,
                        }
                    }
                },
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
            let endpoint = virtual_doh3_endpoint();
            let config = DnsPoolConfig {
                max_in_flight_per_conn: 2,
                encrypted_idle_timeout: Duration::from_secs(30),
                ..DnsPoolConfig::default()
            };

            let results: Vec<_> = (0..4u8).map(|_| Arc::new(Mutex::new(None))).collect();
            for (idx, slot) in results.iter().enumerate() {
                let bucket = Arc::clone(&bucket);
                let shutdown = Arc::clone(&shutdown);
                let tls = Arc::clone(&client_tls);
                let ep = Arc::clone(&endpoint);
                let slot = Arc::clone(slot);
                let tag = (idx + 1) as u8;
                FakeRuntime::spawn_send(async move {
                    let res = execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &ep,
                            tls_config: &tls,
                        },
                        Bytes::from(make_doh3_packet(tag)),
                        config,
                        &shutdown,
                        FakeSendDoh3Spawner,
                    )
                    .await;
                    *slot.lock() = Some(res);
                });
            }

            // Advance virtual clock across PTO so the dropped Initial recovers cleanly.
            for _ in 0..5 {
                rt.advance_and_drive(Duration::from_millis(500));
                if results.iter().all(|s| s.lock().is_some()) {
                    break;
                }
            }
            for (idx, slot) in results.iter().enumerate() {
                let reply = slot
                    .lock()
                    .take()
                    .expect("pooled DoH3 query must complete")
                    .unwrap();
                assert_eq!(reply.packet, make_doh3_packet((idx + 1) as u8));
                assert_eq!(reply.age_secs, 17);
            }
            assert_eq!(
                stats.accepted_connections.load(Ordering::SeqCst),
                1,
                "4 concurrent pooled DoH3 queries must coalesce onto 1 QUIC connection"
            );
            assert_eq!(
                stats.server_open_bidi_blocked.load(Ordering::SeqCst),
                1,
                "DoH3 client must advertise 0 server-initiated bidi streams"
            );

            // Cancel a held stream -> emits STOP_SENDING(H3_REQUEST_CANCELLED),
            // leaving the pooled connection healthy for follow-up queries.
            {
                let mut cancel_fut =
                    std::pin::pin!(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(0xee)),
                        config,
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ));
                assert!(rt.poll_until_stalled(cancel_fut.as_mut()).is_pending());
                assert_eq!(stats.queries_received.load(Ordering::SeqCst), 5);
            }
            rt.run_until_stalled();
            assert!(
                stats.has_stop_sending_code(H3ErrorCode::H3_REQUEST_CANCELLED.value()),
                "cancelling an active DoH3 query must send STOP_SENDING(H3_REQUEST_CANCELLED)"
            );
            let follow_up = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x09)),
                    config,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap();
            assert_eq!(follow_up.packet, make_doh3_packet(0x09));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // Shutdown closes pooled DoH3 connection with H3_NO_ERROR.
            shutdown.trigger();
            rt.run_until_stalled();
            assert!(
                stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()),
                "pooled DoH3 shutdown must send CONNECTION_CLOSE(H3_NO_ERROR)"
            );
        });

        // 2. Local runtime (`FakeLocalRuntime`, !Send): proves pooled + inline
        //    DoH3 run with zero `+ Send` bounds.
        FakeLocalRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let client_tls = Arc::new(client_tls);
            let stats = Arc::new(VirtualServerStats::default());
            FakeLocalRuntime::spawn_local(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_sid, _| VirtualDoh3Action::Echo {
                    age: Some(5),
                    send_1xx: false,
                    send_set_cookie: false,
                },
            ));

            let bucket = Rc::new(RefCell::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
            let endpoint = virtual_doh3_endpoint();

            for tag in [0x11u8, 0x12u8] {
                let reply = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(tag)),
                        DnsPoolConfig::default(),
                        &shutdown,
                        FakeLocalDoh3Spawner,
                    ))
                    .unwrap();
                assert_eq!(reply.packet, make_doh3_packet(tag));
                assert_eq!(reply.age_secs, 5);
            }
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // Inline `exchange_doh3` on `!Send` runtime also succeeds and sends H3_NO_ERROR.
            let inline_reply = rt
                .block_on(exchange_doh3::<VirtualUdpTransport>(
                    addr,
                    &endpoint,
                    &make_doh3_packet(0x13),
                    &client_tls,
                ))
                .unwrap();
            assert_eq!(inline_reply.packet, make_doh3_packet(0x13));
            rt.run_until_stalled();
            assert!(stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()));

            shutdown.trigger();
            rt.run_until_stalled();
        });
    }

    #[test]
    fn pooled_doh3_goaway_stream_id_draining_and_reset_retry_semantics() {
        // 1. RFC 9114 §5.2 GOAWAY(last_stream_id = 4):
        //    - Stream 0 (< 4) drains cleanly once released
        //    - Stream 4 (>= 4) AND unsent deferred query immediately fail as
        //      Retryable (even on ConnReuse::Fresh)
        //    - Retiring connection sends H3_NO_ERROR once Stream 0 completes.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            let release_held = Arc::new(AtomicBool::new(false));
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric.clone(),
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                Some(Arc::clone(&release_held)),
                |sid, _| {
                    if sid == 0 {
                        VirtualDoh3Action::HoldForCancel
                    } else {
                        // Stream 4 triggers GOAWAY(4): Stream 0 (< 4) stays
                        // accepted while Stream 4 (>= 4) is rejected!
                        VirtualDoh3Action::Goaway { last_stream_id: 4 }
                    }
                },
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
            let endpoint = virtual_doh3_endpoint();
            let est = rt
                .block_on(connect_doh3::<VirtualUdpTransport>(
                    addr,
                    endpoint.tls_server_name.as_str(),
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            assert_eq!(
                est.proto.negotiated_alpn().as_deref(),
                Some(b"h3".as_slice())
            );
            let (handle, driver) = new_doh3_mux(
                est,
                Duration::from_secs(30),
                2, // max_in_flight = 2 -> queries 1 & 2 open streams 0 & 4; query 3 sits in deferred
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());

            let out0 = Arc::new(Mutex::new(None));
            let out4 = Arc::new(Mutex::new(None));
            let out_def = Arc::new(Mutex::new(None));
            for (tag, slot) in [(0x31u8, &out0), (0x32u8, &out4), (0x33u8, &out_def)] {
                let h = handle.clone();
                let ep = Arc::clone(&endpoint);
                let slot = Arc::clone(slot);
                FakeRuntime::spawn_send(async move {
                    *slot.lock() = Some(
                        h.send_query(ep, Bytes::from(make_doh3_packet(tag)), ConnReuse::Fresh)
                            .await,
                    );
                });
            }
            rt.run_until_stalled();

            // Stream 4 (>= 4) and deferred query MUST already be released as Retryable!
            assert!(!handle.is_usable(FakeRuntime::now()));
            assert!(
                out0.lock().is_none(),
                "Stream 0 (< GOAWAY 4) must stay alive while draining"
            );
            match out4
                .lock()
                .take()
                .expect("Stream 4 (>= GOAWAY 4) must fail immediately")
            {
                Doh3SendOutcome::Failed { error, retry } => {
                    assert_eq!(
                        error.http_kind(),
                        Some(DnsHttpKind::GoAway { reason: None })
                    );
                    assert_eq!(
                        retry,
                        RetryDisposition::Retryable,
                        "GOAWAY-rejected Fresh stream >= last_stream_id is proven unprocessed"
                    );
                }
                Doh3SendOutcome::Reply(_) => panic!("Stream 4 must be rejected by GOAWAY(4)"),
            }
            match out_def
                .lock()
                .take()
                .expect("unsent deferred query must fail immediately on GOAWAY")
            {
                Doh3SendOutcome::Failed { retry, .. } => {
                    assert_eq!(retry, RetryDisposition::Retryable);
                }
                Doh3SendOutcome::Reply(_) => panic!("deferred query must not run after GOAWAY"),
            }

            // Release Stream 0 -> succeeds cleanly, and retiring driver closes with H3_NO_ERROR!
            release_held.store(true, Ordering::Release);
            fabric.wake_server();
            rt.run_until_stalled();
            match out0
                .lock()
                .take()
                .expect("Stream 0 must finish cleanly during GOAWAY drain")
            {
                Doh3SendOutcome::Reply(reply) => assert_eq!(reply.packet, make_doh3_packet(0x31)),
                Doh3SendOutcome::Failed { error, .. } => {
                    panic!("Stream 0 should finish cleanly during GOAWAY drain, got {error:?}")
                }
            }
            assert!(evicted.load(Ordering::SeqCst));
            assert!(stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()));
        });

        // 2. Transparent pool retry on H3_REQUEST_REJECTED (0x010b) and GOAWAY(0);
        //    terminal non-retry on H3_VERSION_FALLBACK (0x0110) and H3_INTERNAL_ERROR,
        //    plus MAX_CONSECUTIVE_QUIC_STREAM_RESETS (8) eviction.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            let reject_once = Arc::new(AtomicBool::new(true));
            let reject_once_bg = Arc::clone(&reject_once);
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                move |_sid, payload| match doh3_packet_tag(payload) {
                    Some(0x41) if reject_once_bg.swap(false, Ordering::SeqCst) => {
                        VirtualDoh3Action::ResetStream(H3ErrorCode::H3_REQUEST_REJECTED.value())
                    }
                    Some(0x42) => {
                        VirtualDoh3Action::ResetStream(H3ErrorCode::H3_VERSION_FALLBACK.value())
                    }
                    Some(0x43) => {
                        VirtualDoh3Action::ResetStream(H3ErrorCode::H3_INTERNAL_ERROR.value())
                    }
                    Some(0x45) => {
                        VirtualDoh3Action::CloseConnection(H3ErrorCode::H3_EXCESSIVE_LOAD.value())
                    }
                    _ => VirtualDoh3Action::Echo {
                        age: None,
                        send_1xx: false,
                        send_set_cookie: false,
                    },
                },
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
            let endpoint = virtual_doh3_endpoint();
            let cfg = DnsPoolConfig::default();

            // H3_REQUEST_REJECTED (0x010b) transparently retries once and succeeds!
            let rejected_retried = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x41)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap();
            assert_eq!(rejected_retried.packet, make_doh3_packet(0x41));
            assert_eq!(stats.queries_received.load(Ordering::SeqCst), 2);
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // H3_VERSION_FALLBACK (0x0110) stays Terminal (fail-closed: never silently downgrades).
            let fallback_err = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x42)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap_err();
            assert_eq!(
                fallback_err.http_kind(),
                Some(DnsHttpKind::StreamReset {
                    reason: Some(H3ErrorCode::H3_VERSION_FALLBACK.value()),
                })
            );
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // 7 more consecutive RESET_STREAMs (total 8) trigger MAX_CONSECUTIVE_QUIC_STREAM_RESETS
            // graceful close + eviction so the next healthy query opens Conn #2!
            for _ in 0..7 {
                let err = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(0x43)),
                        cfg,
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ))
                    .unwrap_err();
                assert_eq!(
                    err.http_kind(),
                    Some(DnsHttpKind::StreamReset {
                        reason: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                    })
                );
            }
            rt.run_until_stalled();
            assert!(stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()));

            let conn2 = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x44)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap();
            assert_eq!(conn2.packet, make_doh3_packet(0x44));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 2);

            // Server CONNECTION_CLOSE(H3_EXCESSIVE_LOAD) maps to DnsHttpKind::Protocol
            // and evicts Conn #2 so the next healthy query opens Conn #3.
            let close_err = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x45)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap_err();
            assert_eq!(close_err.http_kind(), Some(DnsHttpKind::Protocol));
            let conn3 = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x46)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap();
            assert_eq!(conn3.packet, make_doh3_packet(0x46));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 3);
            shutdown.trigger();
            rt.run_until_stalled();
        });
    }

    #[test]
    fn doh3_early_stop_sending_critical_stream_push_and_alpn_0x0178() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let endpoint = virtual_doh3_endpoint();

        // 1. RFC 9114 §4.1: server sends STOP_SENDING(H3_NO_ERROR) on request
        //    stream while sending a complete 200 OK response (even with tight
        //    32-byte server stream_receive_window) -> both inline and pooled succeed!
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, mut server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            transport.keep_alive_interval(None);
            transport.stream_receive_window(VarInt::from_u32(32));
            server_cfg.transport_config(Arc::new(transport));

            let early_body = make_doh3_packet(0x77);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions {
                    early_reply_stop_sending: Some((
                        H3ErrorCode::H3_NO_ERROR.value(),
                        early_body.clone(),
                    )),
                    ..VirtualDoh3ServerOptions::default()
                },
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            // Large query (> 32 bytes) so client send half is flow-control blocked.
            let mut large_query = vec![
                0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 63,
            ];
            large_query.extend(std::iter::repeat_n(b'a', 63));
            large_query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

            let inline_ok = rt
                .block_on(exchange_doh3::<VirtualUdpTransport>(
                    addr,
                    &endpoint,
                    &large_query,
                    &client_tls,
                ))
                .unwrap();
            assert_eq!(inline_ok.packet, early_body);

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            for _ in 0..2 {
                let pooled_ok = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(large_query.clone()),
                        DnsPoolConfig::default(),
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ))
                    .unwrap();
                assert_eq!(pooled_ok.packet, early_body);
            }
            // 1 inline conn + 1 reused pooled conn = 2 total connections!
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 2);
            rt.run_until_stalled();
            assert!(
                stats.client_reset_frames.load(Ordering::SeqCst) >= 2,
                "RFC 9000 §3.5: peer STOP_SENDING on flow-control-blocked pooled DoH3 request streams must elicit RESET_STREAM frames, saw {}",
                stats.client_reset_frames.load(Ordering::SeqCst)
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 2. Peer opens Push stream (0x01) -> H3_ID_ERROR (0x0108).
        // 3. Peer closes server control stream -> H3_CLOSED_CRITICAL_STREAM (0x0104).
        // 4. Peer sends STOP_SENDING on client control stream -> H3_CLOSED_CRITICAL_STREAM (0x0104).
        for (label, opts, expected_close) in [
            (
                "server push stream",
                VirtualDoh3ServerOptions {
                    send_push_stream: true,
                    ..VirtualDoh3ServerOptions::default()
                },
                H3ErrorCode::H3_ID_ERROR.value(),
            ),
            (
                "server closed control stream",
                VirtualDoh3ServerOptions {
                    close_control_stream: true,
                    ..VirtualDoh3ServerOptions::default()
                },
                H3ErrorCode::H3_CLOSED_CRITICAL_STREAM.value(),
            ),
            (
                "peer STOP_SENDING on client control stream",
                VirtualDoh3ServerOptions {
                    stop_client_control_stream: true,
                    ..VirtualDoh3ServerOptions::default()
                },
                H3ErrorCode::H3_CLOSED_CRITICAL_STREAM.value(),
            ),
        ] {
            FakeRuntime::enter(|rt| {
                let fabric = VirtualUdpFabric::new();
                let _scope = install_virtual_fabric(fabric.clone());
                let (client_tls, server_cfg) =
                    build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
                let stats = Arc::new(VirtualServerStats::default());
                FakeRuntime::spawn_send(run_virtual_doh3_server(
                    fabric,
                    server_cfg,
                    Arc::clone(&stats),
                    opts,
                    None,
                    |_, _| VirtualDoh3Action::HoldForCancel,
                ));

                let err = rt
                    .block_on(exchange_doh3::<VirtualUdpTransport>(
                        addr,
                        &endpoint,
                        &make_doh3_packet(0x55),
                        &client_tls,
                    ))
                    .unwrap_err();
                rt.run_until_stalled();
                assert_eq!(
                    err.http_kind(),
                    Some(DnsHttpKind::Protocol),
                    "{label} must fail with DnsHttpKind::Protocol, got {err:?}"
                );
                assert!(
                    stats.has_close_code(expected_close),
                    "{label} must emit CONNECTION_CLOSE(0x{expected_close:x}), saw {:?}",
                    stats.close_codes()
                );
            });
        }

        // 5. RFC 9001 §8.1 ALPN mismatch ("h2" instead of "h3") -> transport
        //    CONNECTION_CLOSE(0x0178) + DnsTlsKind::AlpnMismatch.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h2"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            let mut multi_alpn = client_tls.doh3_client_config().clone();
            multi_alpn.alpn_protocols = vec![b"h3".to_vec(), b"h2".to_vec()];
            let client_cfg = build_dns_quic_client_config(
                &multi_alpn,
                doh3_transport_config(Duration::from_secs(30)),
                b"h3",
            )
            .unwrap();
            let err = rt
                .block_on(connect_dns_quic::<VirtualUdpTransport>(
                    addr,
                    "virtual.doh3.test",
                    client_cfg,
                ))
                .err()
                .expect("wrong ALPN `h2` must fail DoH3 handshake with AlpnMismatch");
            rt.run_until_stalled();
            assert_eq!(err.tls_kind(), Some(DnsTlsKind::AlpnMismatch));
            let expected_0x0178 = u64::from(TransportErrorCode::crypto(
                TLS_ALERT_NO_APPLICATION_PROTOCOL,
            ));
            assert!(
                stats.has_transport_close_code(expected_0x0178),
                "DoH3 ALPN mismatch must send transport CONNECTION_CLOSE(0x0178), saw {:?}",
                stats.transport_close_codes()
            );
        });
    }

    #[test]
    fn pooled_doh3_driver_cancellation_segmentation_and_stream_credit_exhaustion() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let endpoint = virtual_doh3_endpoint();

        // 1. Direct driver cancellation: active stream is abandoned (Terminal),
        //    unsent deferred Fresh query stays Retryable, on_evict fires, and
        //    CloseOnDropQuic flushes H3_NO_ERROR.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let est = rt
                .block_on(connect_doh3::<VirtualUdpTransport>(
                    addr,
                    endpoint.tls_server_name.as_str(),
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            assert_eq!(
                est.proto.negotiated_alpn().as_deref(),
                Some(b"h3".as_slice())
            );
            let (handle, driver) = new_doh3_mux(
                est,
                Duration::from_secs(30),
                1,
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );

            let active_out = Arc::new(Mutex::new(None));
            let deferred_out = Arc::new(Mutex::new(None));
            for (tag, slot) in [(0x81u8, &active_out), (0x82u8, &deferred_out)] {
                let h = handle.clone();
                let ep = Arc::clone(&endpoint);
                let slot = Arc::clone(slot);
                FakeRuntime::spawn_send(async move {
                    *slot.lock() = Some(
                        h.send_query(ep, Bytes::from(make_doh3_packet(tag)), ConnReuse::Fresh)
                            .await,
                    );
                });
            }
            {
                let mut driver_fut = std::pin::pin!(driver.run());
                assert!(rt.poll_until_stalled(driver_fut.as_mut()).is_pending());
                assert_eq!(stats.queries_received.load(Ordering::SeqCst), 1);
            }
            rt.run_until_stalled();

            assert!(evicted.load(Ordering::SeqCst));
            match active_out
                .lock()
                .take()
                .expect("active query must complete")
            {
                Doh3SendOutcome::Failed { error, retry } => {
                    assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                    assert_eq!(retry, RetryDisposition::Terminal);
                }
                Doh3SendOutcome::Reply(_) => panic!("active query must be abandoned on cancel"),
            }
            match deferred_out
                .lock()
                .take()
                .expect("deferred Fresh query must complete")
            {
                Doh3SendOutcome::Failed { error, retry } => {
                    assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                    assert_eq!(retry, RetryDisposition::Retryable);
                }
                Doh3SendOutcome::Reply(_) => panic!("deferred query must fail cleanly on cancel"),
            }
            assert!(stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()));
        });

        // 2. SleepUntilMono segments MAX_SLEEP_SEGMENT + 30s cleanly.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) = build_virtual_quic_tls(None, &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_, _| VirtualDoh3Action::Echo {
                    age: None,
                    send_1xx: false,
                    send_set_cookie: false,
                },
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let idle_target = MAX_SLEEP_SEGMENT + Duration::from_secs(30);
            let est = rt
                .block_on(connect_doh3::<VirtualUdpTransport>(
                    addr,
                    endpoint.tls_server_name.as_str(),
                    &client_tls,
                    idle_target,
                ))
                .unwrap();
            let (handle, driver) =
                new_doh3_mux(est, idle_target, 4, Arc::clone(&shutdown), move |_| {
                    evicted_cb.store(true, Ordering::SeqCst)
                });
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();
            assert!(!evicted.load(Ordering::SeqCst));
            assert!(handle.is_usable(FakeRuntime::now()));

            rt.advance_and_drive(MAX_SLEEP_SEGMENT);
            assert!(
                !evicted.load(Ordering::SeqCst),
                "Doh3MuxDriver must not evict prematurely after one MAX_SLEEP_SEGMENT"
            );
            rt.advance_and_drive(Duration::from_secs(30));
            assert!(evicted.load(Ordering::SeqCst));
            assert!(!handle.is_usable(FakeRuntime::now()));
        });

        // 3. Stream-credit exhaustion (`max_concurrent_bidi_streams = 0`):
        //    handle flips unusable immediately, racing queries fail fast as
        //    Retryable without phantom cancellations, and cancelling the
        //    stalled query retires cleanly with H3_NO_ERROR.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, mut server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            transport.keep_alive_interval(None);
            transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
            server_cfg.transport_config(Arc::new(transport));

            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            let shutdown = Arc::new(ShutdownSignal::new());
            let evicted = Arc::new(AtomicBool::new(false));
            let evicted_cb = Arc::clone(&evicted);
            let est = rt
                .block_on(connect_doh3::<VirtualUdpTransport>(
                    addr,
                    endpoint.tls_server_name.as_str(),
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            assert_eq!(
                est.proto.negotiated_alpn().as_deref(),
                Some(b"h3".as_slice())
            );
            let (handle, driver) = new_doh3_mux(
                est,
                Duration::from_secs(30),
                4,
                Arc::clone(&shutdown),
                move |_| evicted_cb.store(true, Ordering::SeqCst),
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();
            assert!(handle.is_usable(FakeRuntime::now()));

            {
                let mut stalled_fut = std::pin::pin!(handle.send_query(
                    Arc::clone(&endpoint),
                    Bytes::from(make_doh3_packet(0x91)),
                    ConnReuse::Fresh
                ));
                assert!(rt.poll_until_stalled(stalled_fut.as_mut()).is_pending());
                assert!(!handle.is_usable(FakeRuntime::now()));

                match rt.block_on(handle.send_query(
                    Arc::clone(&endpoint),
                    Bytes::from(make_doh3_packet(0x92)),
                    ConnReuse::Fresh,
                )) {
                    Doh3SendOutcome::Failed { error, retry } => {
                        assert_eq!(error.quic_kind(), Some(DnsQuicKind::Closed));
                        assert_eq!(retry, RetryDisposition::Retryable);
                    }
                    Doh3SendOutcome::Reply(_) => {
                        panic!("send_query on exhausted DoH3 handle must fail fast as Retryable")
                    }
                }
                assert_eq!(handle.pending_cancellations_len(), 0);
            }
            rt.run_until_stalled();
            assert!(evicted.load(Ordering::SeqCst));
            assert!(stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()));
        });
    }

    #[test]
    fn doh3_rfc9114_unknown_close_max_uni_zero_coalesced_goaway_post_header_reset_and_sibling_drain()
     {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let endpoint = virtual_doh3_endpoint();

        // 1. Unknown / GREASE HTTP/3 CONNECTION_CLOSE codes (`0x21`, `0x40`)
        //    map to `DnsHttpKind::Transport` (RFC 9114 §§8, 8.1) and retry
        //    transparently on a reused pooled connection!
        for unknown_code in [0x21u64, 0x40u64] {
            FakeRuntime::enter(|rt| {
                let fabric = VirtualUdpFabric::new();
                let _scope = install_virtual_fabric(fabric.clone());
                let (client_tls, server_cfg) =
                    build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
                let stats = Arc::new(VirtualServerStats::default());
                let close_once = Arc::new(AtomicBool::new(true));
                let close_once_bg = Arc::clone(&close_once);
                FakeRuntime::spawn_send(run_virtual_doh3_server(
                    fabric,
                    server_cfg,
                    Arc::clone(&stats),
                    VirtualDoh3ServerOptions::default(),
                    None,
                    move |_sid, payload| match doh3_packet_tag(payload) {
                        Some(0x52) if close_once_bg.swap(false, Ordering::SeqCst) => {
                            VirtualDoh3Action::CloseConnection(unknown_code)
                        }
                        _ => VirtualDoh3Action::Echo {
                            age: None,
                            send_1xx: false,
                            send_set_cookie: false,
                        },
                    },
                ));

                let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
                let shutdown = Arc::new(ShutdownSignal::new());
                let cfg = DnsPoolConfig::default();

                // Warm Conn #1 so the second query checks out as `ConnReuse::Reused`.
                let warm = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(0x51)),
                        cfg,
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ))
                    .unwrap();
                assert_eq!(warm.packet, make_doh3_packet(0x51));
                assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

                // Query on reused Conn #1 hits unknown/GREASE CONNECTION_CLOSE ->
                // transparently retries on Conn #2 and succeeds!
                let retried = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(0x52)),
                        cfg,
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ))
                    .unwrap();
                assert_eq!(retried.packet, make_doh3_packet(0x52));
                assert_eq!(
                    stats.accepted_connections.load(Ordering::SeqCst),
                    2,
                    "unknown/GREASE H3 close 0x{unknown_code:x} on reused conn must retry on Conn #2"
                );
                shutdown.trigger();
                rt.run_until_stalled();
            });
        }

        // 2. Peer advertising `max_concurrent_uni_streams = 0` forbids opening
        //    the mandatory HTTP/3 client control stream (RFC 9114 §§6.2, 6.2.1):
        //    both inline and pooled drivers MUST fail closed with
        //    `CONNECTION_CLOSE(H3_STREAM_CREATION_ERROR)` and send zero requests.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, mut server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let mut transport = TransportConfig::default();
            transport.initial_rtt(Duration::from_millis(10));
            transport.keep_alive_interval(None);
            transport.max_concurrent_uni_streams(VarInt::from_u32(0));
            server_cfg.transport_config(Arc::new(transport));

            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            let inline_err = rt
                .block_on(exchange_doh3::<VirtualUdpTransport>(
                    addr,
                    &endpoint,
                    &make_doh3_packet(0x61),
                    &client_tls,
                ))
                .unwrap_err();
            rt.run_until_stalled();
            assert_eq!(inline_err.http_kind(), Some(DnsHttpKind::Protocol));
            assert_eq!(stats.queries_received.load(Ordering::SeqCst), 0);
            assert!(
                stats.has_close_code(H3ErrorCode::H3_STREAM_CREATION_ERROR.value()),
                "inline DoH3 must close with H3_STREAM_CREATION_ERROR when uni credit == 0, saw {:?}",
                stats.close_codes()
            );

            stats.clear_close_codes();
            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let pooled_err = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x62)),
                    DnsPoolConfig::default(),
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap_err();
            rt.run_until_stalled();
            assert_eq!(pooled_err.http_kind(), Some(DnsHttpKind::Protocol));
            assert_eq!(stats.queries_received.load(Ordering::SeqCst), 0);
            assert!(
                stats.has_close_code(H3ErrorCode::H3_STREAM_CREATION_ERROR.value()),
                "pooled DoH3 must close with H3_STREAM_CREATION_ERROR when uni credit == 0, saw {:?}",
                stats.close_codes()
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 3. Coalesced cross-stream GOAWAY(0) + RESET_STREAM(H3_REQUEST_CANCELLED),
        //    GOAWAY(0) + RESET_STREAM(H3_REQUEST_REJECTED), and
        //    GOAWAY(0) + CONNECTION_CLOSE(H3_NO_ERROR) on `ConnReuse::Fresh`:
        //    draining peer uni streams before classifying Reset/ConnectionLost
        //    ensures RFC 9114 §5.2 GOAWAY retryability wins and Conn #2 succeeds!
        for (label, first_action) in [
            (
                "GOAWAY(0) + RESET_STREAM(H3_REQUEST_CANCELLED)",
                VirtualDoh3Action::GoawayAndReset {
                    last_stream_id: 0,
                    reset_code: H3ErrorCode::H3_REQUEST_CANCELLED.value(),
                },
            ),
            (
                "GOAWAY(0) + RESET_STREAM(H3_REQUEST_REJECTED)",
                VirtualDoh3Action::GoawayAndReset {
                    last_stream_id: 0,
                    reset_code: H3ErrorCode::H3_REQUEST_REJECTED.value(),
                },
            ),
            (
                "GOAWAY(0) + CONNECTION_CLOSE(H3_NO_ERROR)",
                VirtualDoh3Action::GoawayAndClose {
                    last_stream_id: 0,
                    close_code: H3ErrorCode::H3_NO_ERROR.value(),
                },
            ),
        ] {
            FakeRuntime::enter(|rt| {
                let fabric = VirtualUdpFabric::new();
                let _scope = install_virtual_fabric(fabric.clone());
                let (client_tls, server_cfg) =
                    build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
                let stats = Arc::new(VirtualServerStats::default());
                let fail_first = Arc::new(AtomicBool::new(true));
                let fail_first_bg = Arc::clone(&fail_first);
                FakeRuntime::spawn_send(run_virtual_doh3_server(
                    fabric,
                    server_cfg,
                    Arc::clone(&stats),
                    VirtualDoh3ServerOptions::default(),
                    None,
                    move |_sid, _| {
                        if fail_first_bg.swap(false, Ordering::SeqCst) {
                            first_action
                        } else {
                            VirtualDoh3Action::Echo {
                                age: None,
                                send_1xx: false,
                                send_set_cookie: false,
                            }
                        }
                    },
                ));

                let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
                let shutdown = Arc::new(ShutdownSignal::new());
                let ok = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(0x71)),
                        DnsPoolConfig::default(),
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ))
                    .unwrap_or_else(|err| {
                        panic!(
                            "{label} on Fresh conn must retry transparently on Conn #2, got {err:?}"
                        )
                    });
                assert_eq!(ok.packet, make_doh3_packet(0x71));
                assert_eq!(
                    stats.accepted_connections.load(Ordering::SeqCst),
                    2,
                    "{label} must retire Conn #1 and succeed on Conn #2"
                );
                shutdown.trigger();
                rt.run_until_stalled();
            });
        }

        // 4. Post-header `RESET_STREAM(H3_REQUEST_REJECTED)` (after `200 OK`
        //    headers already arrived) MUST NOT be retried (`RetryDisposition::Terminal`,
        //    RFC 9114 §§4.1.1, 8.1)!
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_, _| VirtualDoh3Action::PostHeaderReset(H3ErrorCode::H3_REQUEST_REJECTED.value()),
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let err = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x72)),
                    DnsPoolConfig::default(),
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap_err();
            assert_eq!(
                err.http_kind(),
                Some(DnsHttpKind::StreamReset {
                    reason: Some(H3ErrorCode::H3_REQUEST_REJECTED.value()),
                })
            );
            assert_eq!(
                stats.queries_received.load(Ordering::SeqCst),
                1,
                "post-header H3_REQUEST_REJECTED must stay Terminal and never retry"
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 5. `MAX_CONSECUTIVE_QUIC_STREAM_RESETS` retires Conn #1 gracefully WITHOUT
        //    aborting a healthy active sibling stream: sibling finishes cleanly,
        //    Conn #1 then closes with H3_NO_ERROR, and the next query opens Conn #2!
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let client_tls = Arc::new(client_tls);
            let stats = Arc::new(VirtualServerStats::default());
            let release_sibling = Arc::new(AtomicBool::new(false));
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric.clone(),
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                Some(Arc::clone(&release_sibling)),
                |_sid, payload| match doh3_packet_tag(payload) {
                    Some(0x80) => VirtualDoh3Action::HoldForCancel,
                    Some(0x81) => {
                        VirtualDoh3Action::ResetStream(H3ErrorCode::H3_INTERNAL_ERROR.value())
                    }
                    _ => VirtualDoh3Action::Echo {
                        age: None,
                        send_1xx: false,
                        send_set_cookie: false,
                    },
                },
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let cfg = DnsPoolConfig::default();

            // Launch healthy sibling stream 0 (held open while 8 sibling streams reset).
            let sibling_out = Arc::new(Mutex::new(None));
            {
                let bucket = Arc::clone(&bucket);
                let shutdown = Arc::clone(&shutdown);
                let ep = Arc::clone(&endpoint);
                let tls = Arc::clone(&client_tls);
                let slot = Arc::clone(&sibling_out);
                FakeRuntime::spawn_send(async move {
                    *slot.lock() = Some(
                        execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                            &bucket,
                            Doh3PoolTarget {
                                server: addr,
                                endpoint: &ep,
                                tls_config: &tls,
                            },
                            Bytes::from(make_doh3_packet(0x80)),
                            cfg,
                            &shutdown,
                            FakeSendDoh3Spawner,
                        )
                        .await,
                    );
                });
            }
            rt.run_until_stalled();
            assert_eq!(stats.queries_received.load(Ordering::SeqCst), 1);
            assert!(sibling_out.lock().is_none());

            // Fire 8 consecutive RESET_STREAMs on the same pooled connection.
            for _ in 0..8 {
                let err = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(0x81)),
                        cfg,
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ))
                    .unwrap_err();
                assert_eq!(
                    err.http_kind(),
                    Some(DnsHttpKind::StreamReset {
                        reason: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                    })
                );
            }
            rt.run_until_stalled();
            // Sibling stream MUST still be alive (NOT aborted!) and Conn #1 must NOT
            // have sent CONNECTION_CLOSE yet.
            assert!(
                sibling_out.lock().is_none(),
                "MAX_CONSECUTIVE_QUIC_STREAM_RESETS must retire gracefully without aborting active sibling stream"
            );
            assert!(
                !stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()),
                "retiring Conn #1 must stay open until active sibling drains"
            );

            // A new query submitted while Conn #1 is retiring immediately dials Conn #2!
            let on_conn2 = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x82)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap();
            assert_eq!(on_conn2.packet, make_doh3_packet(0x82));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 2);

            // Release the held sibling on Conn #1 -> succeeds cleanly and Conn #1 closes!
            release_sibling.store(true, Ordering::Release);
            fabric.wake_server();
            rt.run_until_stalled();
            let sibling_reply = sibling_out
                .lock()
                .take()
                .expect("sibling stream must finish cleanly")
                .unwrap();
            assert_eq!(sibling_reply.packet, make_doh3_packet(0x80));
            assert!(
                stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()),
                "Conn #1 must flush H3_NO_ERROR once active sibling finishes"
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 6. Inline `exchange_doh3`:
        //    (a) 0.5-RTT `GOAWAY(0)` sent right after server `SETTINGS` returns
        //        `DnsHttpKind::GoAway` AND flushes `CONNECTION_CLOSE(H3_NO_ERROR)`.
        //    (b) Tight peer `SETTINGS_MAX_FIELD_SECTION_SIZE = 64` rejects
        //        outbound request cleanly with `DnsHttpKind::RequestBuild`
        //        before opening a request stream.
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions {
                    goaway_on_connect: Some(0),
                    ..VirtualDoh3ServerOptions::default()
                },
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            let err = rt
                .block_on(exchange_doh3::<VirtualUdpTransport>(
                    addr,
                    &endpoint,
                    &make_doh3_packet(0x91),
                    &client_tls,
                ))
                .unwrap_err();
            rt.run_until_stalled();
            assert_eq!(err.http_kind(), Some(DnsHttpKind::GoAway { reason: None }));
            assert!(
                stats.has_close_code(H3ErrorCode::H3_NO_ERROR.value()),
                "inline exchange_doh3 must flush H3_NO_ERROR even after 0.5-RTT GOAWAY(0)"
            );
        });

        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions {
                    peer_max_field_section_size: Some(64),
                    ..VirtualDoh3ServerOptions::default()
                },
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            // Use a pooled driver warmed with server SETTINGS (0.5-RTT) so the
            // peer SETTINGS_MAX_FIELD_SECTION_SIZE=64 is guaranteed received
            // before admitting the request (or inline when SETTINGS arrives before send).
            let shutdown = Arc::new(ShutdownSignal::new());
            let est = rt
                .block_on(connect_doh3::<VirtualUdpTransport>(
                    addr,
                    endpoint.tls_server_name.as_str(),
                    &client_tls,
                    Duration::from_secs(30),
                ))
                .unwrap();
            let (handle, driver) = new_doh3_mux(
                est,
                Duration::from_secs(30),
                4,
                Arc::clone(&shutdown),
                |_| {},
            );
            FakeRuntime::spawn_send(driver.run());
            rt.run_until_stalled();

            match rt.block_on(handle.send_query(
                Arc::clone(&endpoint),
                Bytes::from(make_doh3_packet(0x92)),
                ConnReuse::Fresh,
            )) {
                Doh3SendOutcome::Failed { error, retry } => {
                    assert_eq!(error.http_kind(), Some(DnsHttpKind::RequestBuild));
                    assert_eq!(retry, RetryDisposition::Terminal);
                }
                Doh3SendOutcome::Reply(_) => {
                    panic!("request exceeding peer SETTINGS_MAX_FIELD_SECTION_SIZE must fail")
                }
            }
            assert_eq!(
                stats.queries_received.load(Ordering::SeqCst),
                0,
                "request exceeding peer SETTINGS_MAX_FIELD_SECTION_SIZE must not open a stream"
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 7. Coalesced peer Push stream (0x01) + CONNECTION_CLOSE(H3_NO_ERROR)
        //    on a reused pooled DoH3 connection MUST surface `DnsHttpKind::Protocol`
        //    (terminal, non-retryable) instead of swallowing the uni-stream
        //    protocol error as retryable `DnsHttpKind::Transport`!
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                |_sid, payload| match doh3_packet_tag(payload) {
                    Some(0x95) => VirtualDoh3Action::PushAndClose {
                        close_code: H3ErrorCode::H3_NO_ERROR.value(),
                    },
                    _ => VirtualDoh3Action::Echo {
                        age: None,
                        send_1xx: false,
                        send_set_cookie: false,
                    },
                },
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let cfg = DnsPoolConfig::default();

            let warm = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x94)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap();
            assert_eq!(warm.packet, make_doh3_packet(0x94));
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            let err = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x95)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap_err();
            assert_eq!(
                err.http_kind(),
                Some(DnsHttpKind::Protocol),
                "coalesced Push stream + H3_NO_ERROR close must classify as Protocol, got {err:?}"
            );
            assert_eq!(
                stats.accepted_connections.load(Ordering::SeqCst),
                1,
                "coalesced Push stream violation must stay Terminal without opening Conn #2"
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 8. Coalesced Server Handshake Finished + CONNECTION_CLOSE
        //    arrives with `conn.is_closed() == true` when `Event::Connected` fires:
        //    `ClientControlStream::open_and_drive` MUST NOT misclassify `open(Dir::Uni) == None`
        //    as `H3_STREAM_CREATION_ERROR` (`DnsHttpKind::Protocol`); both inline and
        //    pooled drivers must preserve the peer's actual close (`APPLICATION_ERROR = 0x0c`
        //    per RFC 9000 §10.2.3 during handshake) without sending `H3_STREAM_CREATION_ERROR`!
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions {
                    close_on_handshake: Some(H3ErrorCode::H3_NO_ERROR.value()),
                    ..VirtualDoh3ServerOptions::default()
                },
                None,
                |_, _| VirtualDoh3Action::HoldForCancel,
            ));

            let inline_err = rt
                .block_on(exchange_doh3::<VirtualUdpTransport>(
                    addr,
                    &endpoint,
                    &make_doh3_packet(0x96),
                    &client_tls,
                ))
                .unwrap_err();
            assert_eq!(
                inline_err.quic_kind(),
                Some(DnsQuicKind::Transport { code: 0x0c }),
                "inline coalesced handshake close must preserve peer close (0x0c) instead of H3_STREAM_CREATION_ERROR, got {inline_err:?}"
            );
            assert!(
                !stats.has_close_code(H3ErrorCode::H3_STREAM_CREATION_ERROR.value()),
                "must not fabricate local H3_STREAM_CREATION_ERROR when conn is already closed"
            );

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let pooled_err = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x97)),
                    DnsPoolConfig::default(),
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap_err();
            assert_eq!(
                pooled_err.quic_kind(),
                Some(DnsQuicKind::Transport { code: 0x0c }),
                "pooled coalesced handshake close must preserve peer close (0x0c) instead of H3_STREAM_CREATION_ERROR, got {pooled_err:?}"
            );
            assert!(
                !stats.has_close_code(H3ErrorCode::H3_STREAM_CREATION_ERROR.value()),
                "must not fabricate local H3_STREAM_CREATION_ERROR when conn is already closed"
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });

        // 9. When the 8th consecutive `RESET_STREAM` (`MAX_CONSECUTIVE_QUIC_STREAM_RESETS`)
        //    is `H3_REQUEST_REJECTED`, retirement MUST be published BEFORE waking the
        //    caller so `execute_pooled_doh3` immediately evicts Conn #1 and retries
        //    cleanly on Conn #2 instead of racing back onto the retiring handle!
        FakeRuntime::enter(|rt| {
            let fabric = VirtualUdpFabric::new();
            let _scope = install_virtual_fabric(fabric.clone());
            let (client_tls, server_cfg) =
                build_virtual_quic_tls(Some(Duration::from_secs(30)), &[b"h3"]);
            let stats = Arc::new(VirtualServerStats::default());
            let reject_8th_once = Arc::new(AtomicBool::new(true));
            let reject_8th_bg = Arc::clone(&reject_8th_once);
            FakeRuntime::spawn_send(run_virtual_doh3_server(
                fabric,
                server_cfg,
                Arc::clone(&stats),
                VirtualDoh3ServerOptions::default(),
                None,
                move |_sid, payload| match doh3_packet_tag(payload) {
                    Some(0x98) => {
                        VirtualDoh3Action::ResetStream(H3ErrorCode::H3_INTERNAL_ERROR.value())
                    }
                    Some(0x99) if reject_8th_bg.swap(false, Ordering::SeqCst) => {
                        VirtualDoh3Action::ResetStream(H3ErrorCode::H3_REQUEST_REJECTED.value())
                    }
                    _ => VirtualDoh3Action::Echo {
                        age: None,
                        send_1xx: false,
                        send_set_cookie: false,
                    },
                },
            ));

            let bucket = Arc::new(Mutex::new(RuntimeBucket::<MemoryDuplex>::new()));
            let shutdown = Arc::new(ShutdownSignal::new());
            let cfg = DnsPoolConfig::default();

            for _ in 0..7 {
                let err = rt
                    .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                        &bucket,
                        Doh3PoolTarget {
                            server: addr,
                            endpoint: &endpoint,
                            tls_config: &client_tls,
                        },
                        Bytes::from(make_doh3_packet(0x98)),
                        cfg,
                        &shutdown,
                        FakeSendDoh3Spawner,
                    ))
                    .unwrap_err();
                assert_eq!(
                    err.http_kind(),
                    Some(DnsHttpKind::StreamReset {
                        reason: Some(H3ErrorCode::H3_INTERNAL_ERROR.value()),
                    })
                );
            }
            assert_eq!(stats.accepted_connections.load(Ordering::SeqCst), 1);

            // 8th reset is H3_REQUEST_REJECTED: Conn #1 retires BEFORE wakeup,
            // so caller evicts Conn #1 and succeeds on fresh Conn #2!
            let retried = rt
                .block_on(execute_pooled_doh3::<MemoryDuplex, VirtualUdpTransport, _>(
                    &bucket,
                    Doh3PoolTarget {
                        server: addr,
                        endpoint: &endpoint,
                        tls_config: &client_tls,
                    },
                    Bytes::from(make_doh3_packet(0x99)),
                    cfg,
                    &shutdown,
                    FakeSendDoh3Spawner,
                ))
                .unwrap();
            assert_eq!(retried.packet, make_doh3_packet(0x99));
            assert_eq!(
                stats.accepted_connections.load(Ordering::SeqCst),
                2,
                "8th reset being H3_REQUEST_REJECTED must retire Conn #1 before wakeup and retry on Conn #2"
            );
            shutdown.trigger();
            rt.run_until_stalled();
        });
    }
}
