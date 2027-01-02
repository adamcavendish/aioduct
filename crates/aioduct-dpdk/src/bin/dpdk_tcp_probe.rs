//! Dual-side DPDK TCP HTTP/1.1, HTTPS/1.1, HTTP/2, and hybrid kernel-fallback probe.
//!
//! Supports both [`PortOwnershipMode::DedicatedVf`] and [`PortOwnershipMode::SharedBifurcated`]
//! (`rte_flow_isolate`) across arbitrary `1..=max_queues` workers with streaming byte-for-byte
//! `POST` payload verification and hardware/software TSO benchmarking.

#![forbid(unsafe_code)]
#![deny(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

#[cfg(not(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")))]
compile_error!("dpdk-tcp-probe requires either the `rustls-aws-lc-rs` or `rustls-ring` feature");

use std::collections::VecDeque;
use std::convert::{Infallible, identity};
use std::fs::File;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aioduct::body::StreamingBody;
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::observer::{
    EndpointEvent, EndpointEventKind, Interest, NoopConnectionObservation, NoopRequestObservation,
    Observer, RequestInfo,
};
use aioduct::runtime::tokio_rt::{TcpConnector as TokioTcpConnector, TokioRuntime};
use aioduct::{
    AioductError, ChunkDownloadError, ChunkSink, ClientSideLoadBalancingConfig, ConnectorSend,
    Http2Config, HttpEngine, RequestBuilderExt, StaticResolver,
};
use aioduct_dpdk::{
    AioductDpdkError, DpdkClient, DpdkClientBuilder, DpdkEalConfig, DpdkEndpoint,
    DpdkEndpointDirectory, DpdkPort, DpdkPortConfig, DpdkRuntime, DpdkTcpStream, DpdkWorker,
    EcmpRehashConfig, HybridTcpConnector, Ipv4Cidr, MemoryMode, OffloadOverrides, PollMode,
    PortOwnershipMode, TokioDpdkClient, WorkStealingRetry, balanced_port_spread_for_dst,
    pin_current_thread, read_linux_proc_arp, split_port_range,
};
use aioduct_dpdk_net::{
    ArpTable, Cubic, DctcpConfig, EcnMode, MacAddr, NetConfig, OffloadCaps, PacketDevice, RxPacket,
    SwiftConfig, TcpConfig, TxPacket,
};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt as _, Full};
use hyper::rt::{Read as HyperRead, ReadBuf as HyperReadBuf, ReadBufCursor, Write as HyperWrite};
use hyper::service::service_fn;
use hyper::upgrade;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf as TokioReadBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Server,
    Client,
    KernelServer,
    KernelClient,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    Http1,
    Https1,
    Http2,
    Ws,
}

impl Proto {
    fn uses_tls(self) -> bool {
        matches!(self, Self::Https1 | Self::Http2)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Https1 => "https1",
            Self::Http2 => "http2",
            Self::Ws => "ws",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CcChoice {
    Cubic,
    Dctcp,
    Swift,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workload {
    Upload,
    WsUpload,
    ChunkDownload,
    DiscoveryDrain,
}

impl Workload {
    fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::WsUpload => "ws-upload",
            Self::ChunkDownload => "chunk-download",
            Self::DiscoveryDrain => "discovery-drain",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DownloadMode {
    Vec,
    Chunks,
    Sink,
}

impl DownloadMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Vec => "vec",
            Self::Chunks => "chunks",
            Self::Sink => "sink",
        }
    }
}

struct VerifyChunkSink {
    pattern: Bytes,
    verify: bool,
    expected_total: u64,
    chunk_bytes: u64,
    prepared_total: AtomicU64,
    bounds_ok: AtomicBool,
    pattern_ok: AtomicBool,
    /// Per-chunk contiguous high-water offset written relative to each chunk's
    /// start, or `u64::MAX` if a non-contiguous gap was observed.
    chunk_progress: Vec<AtomicU64>,
}

impl VerifyChunkSink {
    fn new(pattern: Bytes, verify: bool, expected_total: u64, chunk_bytes: u64) -> Self {
        let chunk_bytes = chunk_bytes.max(1);
        let num_chunks = usize::try_from(expected_total.div_ceil(chunk_bytes)).unwrap_or(0);
        let chunk_progress = (0..num_chunks).map(|_| AtomicU64::new(0)).collect();
        Self {
            pattern,
            verify,
            expected_total,
            chunk_bytes,
            prepared_total: AtomicU64::new(u64::MAX),
            bounds_ok: AtomicBool::new(true),
            pattern_ok: AtomicBool::new(true),
            chunk_progress,
        }
    }

    fn verify_complete(&self) -> Result<bool, String> {
        if !self.bounds_ok.load(Ordering::Acquire) {
            return Err("chunk-download(sink) observed out-of-bounds write".to_owned());
        }
        let prepared = self.prepared_total.load(Ordering::Acquire);
        if prepared != u64::MAX && prepared != self.expected_total {
            return Err(format!(
                "chunk-download(sink) prepared size mismatch: prepared={prepared} expected={}",
                self.expected_total
            ));
        }
        for (idx, slot) in self.chunk_progress.iter().enumerate() {
            let c_start = (idx as u64).saturating_mul(self.chunk_bytes);
            let expected_len = c_start
                .saturating_add(self.chunk_bytes)
                .min(self.expected_total)
                .saturating_sub(c_start);
            let got = slot.load(Ordering::Acquire);
            if got != expected_len {
                return Err(format!(
                    "chunk-download(sink) incomplete or gapped coverage in chunk {idx}: got={got} expected={expected_len}"
                ));
            }
        }
        Ok(!self.verify || self.pattern_ok.load(Ordering::Acquire))
    }
}

impl ChunkSink for VerifyChunkSink {
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        self.prepared_total
            .store(total_size.unwrap_or(u64::MAX), Ordering::Release);
        self.bounds_ok.store(true, Ordering::Release);
        self.pattern_ok.store(true, Ordering::Release);
        for slot in &self.chunk_progress {
            slot.store(0, Ordering::Release);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        let len = data.len() as u64;
        let prepared = self.prepared_total.load(Ordering::Acquire);
        let limit = self.expected_total.min(prepared);
        let Some(end) = offset.checked_add(len).filter(|&e| e <= limit) else {
            self.bounds_ok.store(false, Ordering::Release);
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                format!("sink write out of bounds: offset={offset} len={len} limit={limit}"),
            )));
        };
        if self.verify && !verify_pattern(&data, offset, &self.pattern) {
            self.pattern_ok.store(false, Ordering::Release);
        }

        let mut seg_start = offset;
        while seg_start < end {
            let idx = (seg_start / self.chunk_bytes) as usize;
            let c_start = (idx as u64).saturating_mul(self.chunk_bytes);
            let c_end = c_start
                .saturating_add(self.chunk_bytes)
                .min(self.expected_total);
            let seg_end = end.min(c_end);
            let rel_start = seg_start - c_start;
            let rel_end = seg_end - c_start;
            let Some(slot) = self.chunk_progress.get(idx) else {
                self.bounds_ok.store(false, Ordering::Release);
                return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                    format!("sink chunk index {idx} out of range"),
                )));
            };
            let mut cur = slot.load(Ordering::Acquire);
            loop {
                if cur == u64::MAX {
                    break;
                }
                let next = if rel_start > cur {
                    u64::MAX
                } else {
                    cur.max(rel_end)
                };
                if next == cur {
                    break;
                }
                match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            seg_start = seg_end;
        }
        Ok(())
    }
}

fn apply_tcp_cc_and_ecn(mut tcp: TcpConfig, cc: CcChoice, ecn: Option<EcnMode>) -> TcpConfig {
    tcp = match cc {
        CcChoice::Cubic => tcp.with_cc_factory(Cubic::factory()),
        CcChoice::Dctcp => tcp.with_dctcp(DctcpConfig::default()),
        CcChoice::Swift => tcp.with_swift(SwiftConfig::default()),
    };
    if let Some(mode) = ecn {
        tcp.ecn_mode = mode;
    }
    tcp
}

#[derive(Clone, Copy, Debug, Default)]
struct ImpairmentConfig {
    loss_bps: u16,
    reorder_bps: u16,
    seed: u64,
}

impl ImpairmentConfig {
    fn is_enabled(self) -> bool {
        self.loss_bps > 0 || self.reorder_bps > 0
    }
}

#[derive(Default)]
struct ImpairmentCounters {
    rx_seen: AtomicU64,
    rx_dropped: AtomicU64,
    rx_reordered: AtomicU64,
    tx_seen: AtomicU64,
    tx_dropped: AtomicU64,
    tx_reordered: AtomicU64,
}

impl ImpairmentCounters {
    fn log(&self) {
        eprintln!(
            "IMPAIRMENT_STATS rx_seen={} rx_dropped={} rx_reordered={} \
             tx_seen={} tx_dropped={} tx_reordered={}",
            self.rx_seen.load(Ordering::Relaxed),
            self.rx_dropped.load(Ordering::Relaxed),
            self.rx_reordered.load(Ordering::Relaxed),
            self.tx_seen.load(Ordering::Relaxed),
            self.tx_dropped.load(Ordering::Relaxed),
            self.tx_reordered.load(Ordering::Relaxed),
        );
    }
}

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0xA10D_0C70_5EED_0001
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn roll_bps(&mut self) -> u16 {
        (self.next_u64() % 10_000) as u16
    }
}

struct DelayedItem<T> {
    pkt: T,
    remaining_pkts: usize,
    deadline: Instant,
}

/// Deterministic software packet-loss and reordering wrapper around a [`PacketDevice`].
///
/// Strictly opt-in (constructed only when `--inject-loss-bps > 0 || --inject-reorder-bps > 0`)
/// so normal benchmarks run directly on `DpdkQueueDevice` with zero wrapper overhead.
struct ImpairedDevice<D> {
    inner: D,
    cfg: ImpairmentConfig,
    prng: XorShift64,
    counters: Arc<ImpairmentCounters>,
    rx_scratch: Vec<RxPacket>,
    ready_rx: VecDeque<RxPacket>,
    delayed_rx: VecDeque<DelayedItem<RxPacket>>,
    delayed_tx: VecDeque<DelayedItem<TxPacket>>,
    pending_tx: Vec<TxPacket>,
}

#[derive(Clone, Copy)]
enum ImpairmentAction {
    Pass,
    Drop,
    Reorder,
}

impl<D: PacketDevice> ImpairedDevice<D> {
    const MAX_DELAYED_PKTS: usize = 64;
    const MAX_PENDING_TX: usize = 256;
    const REORDER_DELAY_PKTS: usize = 4;
    const REORDER_DEADLINE: Duration = Duration::from_millis(3);

    fn new(inner: D, cfg: ImpairmentConfig, seed: u64, counters: Arc<ImpairmentCounters>) -> Self {
        Self {
            inner,
            cfg,
            prng: XorShift64::new(seed),
            counters,
            rx_scratch: Vec::with_capacity(Self::MAX_DELAYED_PKTS),
            ready_rx: VecDeque::with_capacity(Self::MAX_DELAYED_PKTS),
            delayed_rx: VecDeque::with_capacity(Self::MAX_DELAYED_PKTS),
            delayed_tx: VecDeque::with_capacity(Self::MAX_DELAYED_PKTS),
            pending_tx: Vec::with_capacity(Self::MAX_DELAYED_PKTS),
        }
    }

    fn classify_packet(
        prng: &mut XorShift64,
        cfg: ImpairmentConfig,
        delayed_len: usize,
    ) -> ImpairmentAction {
        let roll = prng.roll_bps();
        if roll < cfg.loss_bps {
            ImpairmentAction::Drop
        } else if roll < cfg.loss_bps.saturating_add(cfg.reorder_bps)
            && delayed_len < Self::MAX_DELAYED_PKTS
        {
            ImpairmentAction::Reorder
        } else {
            ImpairmentAction::Pass
        }
    }

    fn enqueue_delayed<T>(queue: &mut VecDeque<DelayedItem<T>>, pkt: T, now: Instant) {
        queue.push_back(DelayedItem {
            pkt,
            remaining_pkts: Self::REORDER_DELAY_PKTS,
            deadline: now + Self::REORDER_DEADLINE,
        });
    }

    fn tick_delayed<T>(queue: &mut VecDeque<DelayedItem<T>>) {
        for item in queue {
            item.remaining_pkts = item.remaining_pkts.saturating_sub(1);
        }
    }

    fn drain_due<T>(
        queue: &mut VecDeque<DelayedItem<T>>,
        now: Instant,
        limit: usize,
        out: &mut Vec<T>,
    ) {
        let before = out.len();
        while out.len() - before < limit {
            let Some(front) = queue.front() else {
                break;
            };
            if front.remaining_pkts == 0 || now >= front.deadline {
                if let Some(item) = queue.pop_front() {
                    out.push(item.pkt);
                }
            } else {
                break;
            }
        }
    }

    fn drain_ready_rx(&mut self, limit: usize, out: &mut Vec<RxPacket>) {
        let before = out.len();
        while out.len() - before < limit {
            let Some(pkt) = self.ready_rx.pop_front() else {
                break;
            };
            out.push(pkt);
        }
    }

    fn flush_due_tx(&mut self, now: Instant) {
        if !self.pending_tx.is_empty() {
            let _ = self.inner.tx_burst(&mut self.pending_tx);
        }
        let room = Self::MAX_PENDING_TX.saturating_sub(self.pending_tx.len());
        let before = self.pending_tx.len();
        Self::drain_due(&mut self.delayed_tx, now, room, &mut self.pending_tx);
        if self.pending_tx.len() > before {
            let _ = self.inner.tx_burst(&mut self.pending_tx);
        }
    }
}

impl<D: PacketDevice> PacketDevice for ImpairedDevice<D> {
    fn mac_addr(&self) -> MacAddr {
        self.inner.mac_addr()
    }

    fn mtu(&self) -> u16 {
        self.inner.mtu()
    }

    fn offloads(&self) -> OffloadCaps {
        self.inner.offloads()
    }

    fn receives_arp(&self) -> bool {
        self.inner.receives_arp()
    }

    fn rx_burst(&mut self, out: &mut Vec<RxPacket>, max: usize) -> usize {
        let now = Instant::now();
        // Flush any expired delayed TX frames on every worker tick so tail packets never stall.
        self.flush_due_tx(now);

        let before = out.len();
        self.drain_ready_rx(max, out);
        let room = max.saturating_sub(out.len() - before);
        Self::drain_due(&mut self.delayed_rx, now, room, out);
        let remaining = max.saturating_sub(out.len() - before);
        if remaining == 0 {
            return out.len() - before;
        }

        self.rx_scratch.clear();
        let _ = self.inner.rx_burst(&mut self.rx_scratch, remaining);
        for pkt in self.rx_scratch.drain(..) {
            self.counters.rx_seen.fetch_add(1, Ordering::Relaxed);
            match Self::classify_packet(&mut self.prng, self.cfg, self.delayed_rx.len()) {
                ImpairmentAction::Drop => {
                    self.counters.rx_dropped.fetch_add(1, Ordering::Relaxed);
                    self.inner.recycle_rx_buf(pkt.data);
                }
                ImpairmentAction::Reorder => {
                    self.counters.rx_reordered.fetch_add(1, Ordering::Relaxed);
                    Self::enqueue_delayed(&mut self.delayed_rx, pkt, now);
                }
                ImpairmentAction::Pass => {
                    if self.ready_rx.is_empty() && out.len() - before < max {
                        out.push(pkt);
                    } else {
                        self.ready_rx.push_back(pkt);
                    }
                    Self::tick_delayed(&mut self.delayed_rx);
                    let room = max.saturating_sub(out.len() - before);
                    Self::drain_due(&mut self.delayed_rx, now, room, out);
                }
            }
        }
        let room = max.saturating_sub(out.len() - before);
        Self::drain_due(&mut self.delayed_rx, now, room, out);
        out.len() - before
    }

    fn tx_burst(&mut self, frames: &mut Vec<TxPacket>) -> usize {
        let now = Instant::now();
        self.flush_due_tx(now);
        let room = Self::MAX_PENDING_TX.saturating_sub(self.pending_tx.len());
        let accept = frames.len().min(room);
        for pkt in frames.drain(..accept) {
            self.counters.tx_seen.fetch_add(1, Ordering::Relaxed);
            match Self::classify_packet(&mut self.prng, self.cfg, self.delayed_tx.len()) {
                ImpairmentAction::Drop => {
                    self.counters.tx_dropped.fetch_add(1, Ordering::Relaxed);
                    drop(pkt);
                }
                ImpairmentAction::Reorder => {
                    self.counters.tx_reordered.fetch_add(1, Ordering::Relaxed);
                    Self::enqueue_delayed(&mut self.delayed_tx, pkt, now);
                }
                ImpairmentAction::Pass => {
                    self.pending_tx.push(pkt);
                    Self::tick_delayed(&mut self.delayed_tx);
                }
            }
        }
        self.flush_due_tx(now);
        accept
    }

    fn alloc_tx_buf(&mut self, min_cap: usize) -> Vec<u8> {
        self.inner.alloc_tx_buf(min_cap)
    }

    fn recycle_rx_buf(&mut self, buf: Vec<u8>) {
        self.inner.recycle_rx_buf(buf);
    }
}

struct ServedOnComplete {
    served_reqs: Arc<AtomicU64>,
    expected_total: Option<u64>,
    done: Arc<AtomicBool>,
}

impl Drop for ServedOnComplete {
    fn drop(&mut self) {
        record_served_request(&self.served_reqs, self.expected_total, &self.done);
    }
}

struct PatternBody {
    offset: u64,
    remaining: u64,
    chunk: Bytes,
    _on_complete: Option<ServedOnComplete>,
}

fn build_pattern_chunk(chunk_size: usize) -> Bytes {
    let mut buf = vec![0u8; chunk_size];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((i & 0xff) as u8) ^ 0xA5;
    }
    Bytes::from(buf)
}

impl PatternBody {
    fn new(total_bytes: u64, chunk: Bytes) -> Self {
        Self::from_offset(0, total_bytes, chunk, None)
    }

    fn from_offset(
        offset: u64,
        total_bytes: u64,
        chunk: Bytes,
        on_complete: Option<ServedOnComplete>,
    ) -> Self {
        Self {
            offset,
            remaining: total_bytes,
            chunk,
            _on_complete: on_complete,
        }
    }
}

impl Body for PatternBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        let period = self.chunk.len();
        let pos = (self.offset as usize) % period;
        let take = (self.remaining as usize).min(period - pos);
        self.offset += take as u64;
        self.remaining -= take as u64;
        let data = if pos == 0 && take == period {
            self.chunk.clone()
        } else {
            self.chunk.slice(pos..pos + take)
        };
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

enum ProbeRespBody {
    Full(Full<Bytes>),
    Pattern(PatternBody),
}

impl Body for ProbeRespBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(body) => Pin::new(body).poll_frame(cx),
            Self::Pattern(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(body) => body.is_end_stream(),
            Self::Pattern(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(body) => body.size_hint(),
            Self::Pattern(body) => body.size_hint(),
        }
    }
}

fn verify_pattern(mut chunk: &[u8], mut offset: u64, expected: &[u8]) -> bool {
    let period = expected.len();
    while !chunk.is_empty() {
        let pos = (offset as usize) % period;
        let take = chunk.len().min(period - pos);
        if chunk[..take] != expected[pos..pos + take] {
            return false;
        }
        chunk = &chunk[take..];
        offset += take as u64;
    }
    true
}

/// Safe adapter bridging [`DpdkTcpStream`] (`aioduct::io::{PollRead, PollWrite}`) to `tokio::io`.
struct TokioIoAdapter {
    inner: DpdkTcpStream,
}

impl TokioIoAdapter {
    fn new(inner: DpdkTcpStream) -> Self {
        Self { inner }
    }
}

impl AsyncRead for TokioIoAdapter {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut TokioReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let cap = buf.remaining();
        if cap == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        match PollRead::poll_read(&mut this.inner, cx, buf.initialize_unfilled()) {
            Poll::Ready(Ok(ReadStatus::Bytes(n))) => {
                if n == 0 || n > cap {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PollRead returned an out-of-range byte count",
                    )));
                }
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(ReadStatus::Eof)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TokioIoAdapter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        PollWrite::poll_write(&mut self.get_mut().inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_flush(&mut self.get_mut().inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_shutdown(&mut self.get_mut().inner, cx)
    }

    fn is_write_vectored(&self) -> bool {
        PollWrite::is_write_vectored(&self.inner)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        PollWrite::poll_write_vectored(&mut self.get_mut().inner, cx, bufs)
    }
}

/// Safe adapter bridging `aioduct::io::{PollRead, PollWrite}` (e.g. [`DpdkTcpStream`]) to `hyper::rt`.
struct PollHyperIoAdapter<T> {
    inner: T,
    scratch: Vec<u8>,
}

impl<T> PollHyperIoAdapter<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            scratch: vec![0u8; 64 * 1024],
        }
    }
}

impl<T: PollRead + Unpin> HyperRead for PollHyperIoAdapter<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let cap = buf.remaining().min(self.scratch.len());
        if cap == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        match PollRead::poll_read(&mut this.inner, cx, &mut this.scratch[..cap]) {
            Poll::Ready(Ok(ReadStatus::Bytes(n))) => {
                if n == 0 || n > cap {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PollRead returned an out-of-range byte count",
                    )));
                }
                buf.put_slice(&this.scratch[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(ReadStatus::Eof)) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: PollWrite + Unpin> HyperWrite for PollHyperIoAdapter<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match PollWrite::poll_write(&mut self.get_mut().inner, cx, buf) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "PollWrite accepted zero bytes for a non-empty buffer",
            ))),
            Poll::Ready(Ok(n)) if n > buf.len() => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PollWrite reported more bytes written than offered",
            ))),
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_flush(&mut self.get_mut().inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        PollWrite::poll_shutdown(&mut self.get_mut().inner, cx)
    }

    fn is_write_vectored(&self) -> bool {
        PollWrite::is_write_vectored(&self.inner)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let offered = bufs
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.len()));
        if offered == 0 {
            return Poll::Ready(Ok(0));
        }
        match PollWrite::poll_write_vectored(&mut self.get_mut().inner, cx, bufs) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "PollWrite accepted zero bytes for a non-empty buffer",
            ))),
            Poll::Ready(Ok(n)) if n > offered => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PollWrite reported more bytes written than offered",
            ))),
            other => other,
        }
    }
}

/// Safe adapter bridging `tokio::io` (e.g., `tokio_rustls::server::TlsStream`) to `hyper::rt`.
struct HyperIoAdapter<T> {
    inner: T,
    scratch: Vec<u8>,
}

impl<T> HyperIoAdapter<T> {
    fn new(inner: T) -> Self {
        Self {
            inner,
            scratch: vec![0u8; 64 * 1024],
        }
    }
}

impl<T: AsyncRead + Unpin> HyperRead for HyperIoAdapter<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let cap = buf.remaining().min(this.scratch.len());
        let mut tbuf = TokioReadBuf::new(&mut this.scratch[..cap]);
        match Pin::new(&mut this.inner).poll_read(cx, &mut tbuf) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(tbuf.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> HyperWrite for HyperIoAdapter<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
struct TokioHyperExecutor;

impl<F> hyper::rt::Executor<F> for TokioHyperExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

struct Args {
    role: Role,
    proto: Proto,
    mode: PortOwnershipMode,
    hugepages: bool,
    file_prefix: String,
    no_huge_mb: u32,
    lcores: Option<String>,
    pci: Option<String>,
    iova_mode: Option<String>,
    workers: usize,
    worker_cores: Vec<usize>,
    local_ip: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    iface: Option<String>,
    peer_ip: Option<Ipv4Addr>,
    peer_mac: Option<MacAddr>,
    base_port: u16,
    client_port_start: u16,
    client_port_end: u16,
    mtu: u16,
    size_mb: u64,
    warmup_mb: u64,
    requests_per_worker: usize,
    streams_per_worker: usize,
    chunk_kb: usize,
    verify: bool,
    cipher: String,
    ca_cert_path: Option<String>,
    cert_path: String,
    key_path: String,
    dpdk_cidr: Option<Ipv4Cidr>,
    kernel_fallback_port: Option<u16>,
    hybrid_kernel_url: Option<String>,
    disable_hw_rx_cksum: bool,
    disable_hw_tx_cksum: bool,
    disable_hw_tso: bool,
    busy_poll: bool,
    server_expected_reqs: Option<u64>,
    impairment: ImpairmentConfig,
    cc: CcChoice,
    ecn: Option<EcnMode>,
    port_spread: bool,
    workload: Workload,
    download_mode: DownloadMode,
    chunk_mb: u64,
    object_host: String,
    server_delay_q0_ms: u64,
}

fn parse_args() -> Result<Args, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        return Err(
            "usage: dpdk-tcp-probe <server|client|kernel-server|kernel-client> \
             [--proto http1|https1|http2|ws] [--workload upload|ws-upload|chunk-download|discovery-drain] \
             [--download-mode vec|chunks|sink] [--mode vf|bifurcated] [--huge|--no-huge] \
             [--workers N] [--local-ip IP] [--chunk-mb N] [--object-host HOST] \
             [--server-delay-q0-ms MS] [--cc cubic|dctcp|swift] \
             [--ecn disabled|rfc3168|dctcp] [--no-port-spread] ..."
                .into(),
        );
    }
    let role = match raw[0].as_str() {
        "server" => Role::Server,
        "client" => Role::Client,
        "kernel-server" => Role::KernelServer,
        "kernel-client" => Role::KernelClient,
        other => {
            return Err(format!(
                "expected role `server`, `client`, `kernel-server`, or `kernel-client`, got `{other}`"
            ));
        }
    };

    let mut args = Args {
        role,
        proto: Proto::Http1,
        mode: PortOwnershipMode::SharedBifurcated,
        hugepages: false,
        file_prefix: "aioduct_tcp".to_owned(),
        no_huge_mb: 512,
        lcores: None,
        pci: None,
        iova_mode: Some("va".to_owned()),
        workers: 1,
        worker_cores: Vec::new(),
        local_ip: Ipv4Addr::UNSPECIFIED,
        prefix_len: 24,
        gateway: Ipv4Addr::UNSPECIFIED,
        iface: Some("bond0".to_owned()),
        peer_ip: None,
        peer_mac: None,
        base_port: 45300,
        client_port_start: 41000,
        client_port_end: 44000,
        mtu: 1500,
        size_mb: 256,
        warmup_mb: 16,
        requests_per_worker: 1,
        streams_per_worker: 1,
        chunk_kb: 256,
        verify: true,
        cipher: "aes128".to_owned(),
        ca_cert_path: None,
        cert_path: String::new(),
        key_path: String::new(),
        dpdk_cidr: None,
        kernel_fallback_port: None,
        hybrid_kernel_url: None,
        disable_hw_rx_cksum: false,
        disable_hw_tx_cksum: false,
        disable_hw_tso: false,
        busy_poll: true,
        server_expected_reqs: None,
        impairment: ImpairmentConfig {
            loss_bps: 0,
            reorder_bps: 0,
            seed: 0xA10D_0C70_5EED_0001,
        },
        cc: CcChoice::Cubic,
        ecn: None,
        port_spread: true,
        workload: Workload::Upload,
        download_mode: DownloadMode::Vec,
        chunk_mb: 64,
        object_host: "obj.dpdk.local".to_owned(),
        server_delay_q0_ms: 0,
    };

    let mut i = 1usize;
    while i < raw.len() {
        let key = raw[i].as_str();
        let next = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {key}"))
        };
        match key {
            "--proto" => {
                let v = next(&mut i)?;
                args.proto = match v.as_str() {
                    "http1" | "h1" => Proto::Http1,
                    "https1" | "https" => Proto::Https1,
                    "http2" | "h2" => Proto::Http2,
                    "ws" | "websocket" => Proto::Ws,
                    _ => return Err(format!("unknown --proto {v}")),
                };
            }
            "--mode" => {
                let v = next(&mut i)?;
                args.mode = match v.as_str() {
                    "vf" | "dedicated" => PortOwnershipMode::DedicatedVf,
                    "bifurcated" | "shared" => PortOwnershipMode::SharedBifurcated,
                    _ => return Err(format!("unknown --mode {v}")),
                };
            }
            "--huge" => args.hugepages = true,
            "--no-huge" => args.hugepages = false,
            "--file-prefix" => args.file_prefix = next(&mut i)?,
            "--no-huge-mb" => {
                args.no_huge_mb = next(&mut i)?.parse().map_err(|e| format!("bad mb: {e}"))?;
            }
            "--lcores" => args.lcores = Some(next(&mut i)?),
            "--pci" => args.pci = Some(next(&mut i)?),
            "--iova-mode" => args.iova_mode = Some(next(&mut i)?),
            "--workers" => {
                args.workers = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad workers: {e}"))?;
            }
            "--worker-cores" => {
                let s = next(&mut i)?;
                args.worker_cores = s
                    .split(',')
                    .filter(|p| !p.is_empty())
                    .map(|p| p.parse::<usize>().map_err(|e| format!("bad core {p}: {e}")))
                    .collect::<Result<_, _>>()?;
            }
            "--local-ip" => {
                args.local_ip = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad local-ip: {e}"))?;
            }
            "--prefix-len" => {
                args.prefix_len = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad prefix: {e}"))?;
            }
            "--gateway" => {
                args.gateway = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad gateway: {e}"))?;
            }
            "--iface" => args.iface = Some(next(&mut i)?),
            "--peer-ip" => {
                args.peer_ip = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad peer-ip: {e}"))?,
                );
            }
            "--peer-mac" => {
                args.peer_mac = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad peer-mac: {e}"))?,
                );
            }
            "--base-port" => {
                args.base_port = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad base-port: {e}"))?;
            }
            "--client-port-start" => {
                args.client_port_start = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad client-port-start: {e}"))?;
            }
            "--client-port-end" => {
                args.client_port_end = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad client-port-end: {e}"))?;
            }
            "--mtu" => {
                args.mtu = next(&mut i)?.parse().map_err(|e| format!("bad mtu: {e}"))?;
            }
            "--size-mb" => {
                args.size_mb = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad size-mb: {e}"))?;
            }
            "--warmup-mb" => {
                args.warmup_mb = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad warmup-mb: {e}"))?;
            }
            "--reqs" => {
                args.requests_per_worker = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad reqs: {e}"))?;
            }
            "--streams" => {
                args.streams_per_worker = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad streams: {e}"))?;
            }
            "--chunk-kb" => {
                args.chunk_kb = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad chunk-kb: {e}"))?;
            }
            "--verify" => {
                args.verify = next(&mut i)? != "0";
            }
            "--cipher" => args.cipher = next(&mut i)?,
            "--ca-cert" => args.ca_cert_path = Some(next(&mut i)?),
            "--cert" => args.cert_path = next(&mut i)?,
            "--key" => args.key_path = next(&mut i)?,
            "--dpdk-cidr" => {
                args.dpdk_cidr = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad dpdk-cidr: {e}"))?,
                );
            }
            "--kernel-fallback-port" => {
                args.kernel_fallback_port = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad kernel-fallback-port: {e}"))?,
                );
            }
            "--hybrid-kernel-url" => args.hybrid_kernel_url = Some(next(&mut i)?),
            "--disable-hw-rx-cksum" => args.disable_hw_rx_cksum = true,
            "--disable-hw-tx-cksum" => args.disable_hw_tx_cksum = true,
            "--disable-hw-tso" => args.disable_hw_tso = true,
            "--adaptive-poll" => args.busy_poll = false,
            "--expected-reqs" => {
                args.server_expected_reqs = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|e| format!("bad expected-reqs: {e}"))?,
                );
            }
            "--inject-loss-bps" => {
                let v: u16 = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad inject-loss-bps: {e}"))?;
                if v > 10_000 {
                    return Err("inject-loss-bps must be <= 10000".into());
                }
                args.impairment.loss_bps = v;
            }
            "--inject-reorder-bps" => {
                let v: u16 = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad inject-reorder-bps: {e}"))?;
                if v > 10_000 {
                    return Err("inject-reorder-bps must be <= 10000".into());
                }
                args.impairment.reorder_bps = v;
            }
            "--inject-seed" => {
                args.impairment.seed = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad inject-seed: {e}"))?;
            }
            "--cc" => {
                args.cc = match next(&mut i)?.as_str() {
                    "cubic" => CcChoice::Cubic,
                    "dctcp" => CcChoice::Dctcp,
                    "swift" => CcChoice::Swift,
                    other => {
                        return Err(format!("expected --cc cubic|dctcp|swift, got `{other}`"));
                    }
                };
            }
            "--ecn" => {
                args.ecn = Some(match next(&mut i)?.as_str() {
                    "disabled" => EcnMode::Disabled,
                    "rfc3168" => EcnMode::Rfc3168,
                    "dctcp" => EcnMode::Dctcp,
                    other => {
                        return Err(format!(
                            "expected --ecn disabled|rfc3168|dctcp, got `{other}`"
                        ));
                    }
                });
            }
            "--no-port-spread" => args.port_spread = false,
            "--workload" => {
                args.workload = match next(&mut i)?.as_str() {
                    "upload" => Workload::Upload,
                    "ws-upload" => Workload::WsUpload,
                    "chunk-download" => Workload::ChunkDownload,
                    "discovery-drain" => Workload::DiscoveryDrain,
                    other => {
                        return Err(format!(
                            "expected --workload upload|ws-upload|chunk-download|discovery-drain, got `{other}`"
                        ));
                    }
                };
            }
            "--download-mode" => {
                args.download_mode = match next(&mut i)?.as_str() {
                    "vec" => DownloadMode::Vec,
                    "chunks" => DownloadMode::Chunks,
                    "sink" => DownloadMode::Sink,
                    other => {
                        return Err(format!(
                            "expected --download-mode vec|chunks|sink, got `{other}`"
                        ));
                    }
                };
            }
            "--chunk-mb" => {
                args.chunk_mb = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad chunk-mb: {e}"))?;
            }
            "--object-host" => {
                let host = next(&mut i)?;
                if host.is_empty() {
                    return Err("object-host must be non-empty".into());
                }
                args.object_host = host;
            }
            "--server-delay-q0-ms" => {
                args.server_delay_q0_ms = next(&mut i)?
                    .parse()
                    .map_err(|e| format!("bad server-delay-q0-ms: {e}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    if args.gateway.is_unspecified() {
        args.gateway = args.local_ip;
    }
    if args.workers == 0
        || args.workers > usize::from(u16::MAX - args.base_port) + 1
        || args.workers > usize::from(u16::MAX)
        || args.base_port == 0
        || args.chunk_kb == 0
        || args.requests_per_worker == 0
        || args.streams_per_worker == 0
        || args.size_mb == 0
        || args.chunk_mb == 0
    {
        return Err(
            "invalid worker count, port range, chunk size, stream count, or request count/size"
                .into(),
        );
    }
    Ok(args)
}

fn load_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    if path.ends_with(".der") {
        let raw =
            std::fs::read(Path::new(path)).map_err(|e| format!("read cert der {path}: {e}"))?;
        return Ok(vec![rustls::pki_types::CertificateDer::from(raw)]);
    }
    let cert_file = File::open(Path::new(path)).map_err(|e| format!("open cert {path}: {e}"))?;
    <rustls::pki_types::CertificateDer<'static> as rustls::pki_types::pem::PemObject>::pem_reader_iter(cert_file)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse certs {path}: {e}"))
}

fn load_cert_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<
    (
        Vec<rustls::pki_types::CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    String,
> {
    let certs = load_certs(cert_path)?;
    let key = if key_path.ends_with(".der") {
        let raw = std::fs::read(Path::new(key_path))
            .map_err(|e| format!("read key der {key_path}: {e}"))?;
        rustls::pki_types::PrivateKeyDer::Pkcs8(raw.into())
    } else {
        let key_file =
            File::open(Path::new(key_path)).map_err(|e| format!("open key {key_path}: {e}"))?;
        match <rustls::pki_types::PrivateKeyDer<'static> as rustls::pki_types::pem::PemObject>::from_pem_reader(key_file) {
            Ok(key) => key,
            Err(rustls::pki_types::pem::Error::NoItemsFound) => {
                return Err("no private key found in PEM".to_owned());
            }
            Err(e) => return Err(format!("parse key {key_path}: {e}")),
        }
    };
    Ok((certs, key))
}

fn make_crypto_provider(cipher: &str) -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "rustls-aws-lc-rs")]
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    #[cfg(all(feature = "rustls-ring", not(feature = "rustls-aws-lc-rs")))]
    #[allow(
        deprecated,
        reason = "rustls-ring explicitly selects the ring provider"
    )]
    let mut provider = rustls::crypto::ring::default_provider();

    let (first, second) = if cipher == "aes256" {
        (
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        )
    } else {
        (
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        )
    };
    provider.cipher_suites.sort_by_key(|suite| {
        if suite.suite() == first {
            0
        } else if suite.suite() == second {
            1
        } else {
            2
        }
    });
    Arc::new(provider)
}

fn make_server_tls(args: &Args) -> Result<Option<tokio_rustls::TlsAcceptor>, String> {
    if !args.proto.uses_tls() {
        return Ok(None);
    }
    let (certs, key) = load_cert_and_key(&args.cert_path, &args.key_path)?;
    let provider = make_crypto_provider(&args.cipher);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("server tls versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("server cert: {e}"))?;
    tls.alpn_protocols = match args.proto {
        Proto::Http2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Proto::Https1 => vec![b"http/1.1".to_vec()],
        Proto::Http1 | Proto::Ws => Vec::new(),
    };
    Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls))))
}

fn make_client_tls(args: &Args) -> Result<Option<aioduct::tls::RustlsConnector>, String> {
    if !args.proto.uses_tls() {
        return Ok(None);
    }
    let root_path = args.ca_cert_path.as_deref().unwrap_or(&args.cert_path);
    let certs = load_certs(root_path)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|e| format!("add root cert: {e}"))?;
    }
    let provider = make_crypto_provider(&args.cipher);
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("client tls versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = match args.proto {
        Proto::Http2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Proto::Https1 => vec![b"http/1.1".to_vec()],
        Proto::Http1 | Proto::Ws => Vec::new(),
    };
    Ok(Some(aioduct::tls::RustlsConnector::new(Arc::new(cfg))))
}

fn init_dpdk(args: &Args) -> Result<(DpdkRuntime, Arc<DpdkPort>), AioductDpdkError> {
    let memory = if args.hugepages {
        MemoryMode::HugePages {
            file_prefix: args.file_prefix.clone(),
            in_memory: true,
        }
    } else {
        MemoryMode::NoHuge {
            memory_mb: args.no_huge_mb,
        }
    };
    let mut eal = DpdkEalConfig::default();
    eal.program_name = "dpdk-tcp-probe".to_owned();
    eal.lcores = args.lcores.clone();
    eal.pci_allow = args.pci.clone().into_iter().collect();
    eal.memory = memory;
    eal.iova_mode = args.iova_mode.clone();
    let runtime = DpdkRuntime::init(&eal)?;
    let info = runtime.probe_port(0)?;
    eprintln!(
        "DPDK version={} port0 driver={} mac={} mtu={} max_rxq={} max_txq={} \
         hw_tcp=(rx_cksum={},tx_cksum={},tso={})",
        runtime.version(),
        info.driver_name,
        info.mac,
        info.mtu,
        info.max_rx_queues,
        info.max_tx_queues,
        info.offloads.rx_tcp_cksum,
        info.offloads.tx_tcp_cksum,
        info.offloads.tx_tcp_tso
    );

    let mut offloads = OffloadOverrides::default();
    offloads.disable_hw_rx_cksum = args.disable_hw_rx_cksum;
    offloads.disable_hw_tx_cksum = args.disable_hw_tx_cksum;
    offloads.disable_hw_tso = args.disable_hw_tso;

    let mut port_cfg = DpdkPortConfig::default();
    port_cfg.port_id = 0;
    port_cfg.num_queues = args.workers as u16;
    port_cfg.ownership_mode = args.mode;
    port_cfg.mtu = args.mtu;
    port_cfg.rx_desc = 4096;
    port_cfg.tx_desc = 2048;
    port_cfg.mbufs_per_queue = 8192;
    port_cfg.mempool_cache_size = 256;
    port_cfg.offloads = offloads;
    let port = runtime.open_port(&port_cfg)?;
    let caps = port.active_caps();
    eprintln!(
        "Port0 active: mac={} mtu={} isolated={} rss={} \
         rx_cksum=(ip={},tcp={}) tx_cksum=(ip={},tcp={}) tso=({},max={})",
        caps.mac,
        caps.mtu,
        caps.flow_isolated,
        caps.rss_enabled,
        caps.offloads.rx_ipv4_cksum,
        caps.offloads.rx_tcp_cksum,
        caps.offloads.tx_ipv4_cksum,
        caps.offloads.tx_tcp_cksum,
        caps.offloads.tx_tcp_tso,
        caps.offloads.max_tso_payload
    );
    Ok((runtime, port))
}

fn collect_neighbors(args: &Args) -> Result<Vec<(Ipv4Addr, MacAddr)>, String> {
    let mut neighbors = read_linux_proc_arp(args.iface.as_deref()).unwrap_or_default();
    if let Some(peer) = args.peer_ip {
        let next_hop = ArpTable::new(args.local_ip, args.prefix_len, args.gateway).next_hop(peer);
        if let Some(mac) = args.peer_mac {
            if mac == MacAddr::ZERO || mac.is_broadcast() {
                return Err("invalid next-hop MAC".into());
            }
            neighbors.push((next_hop, mac));
        }
        if args.mode == PortOwnershipMode::SharedBifurcated
            && !neighbors.iter().any(|(ip, _)| *ip == next_hop)
        {
            return Err(format!(
                "shared port has no neighbor for {next_hop}, supply --peer-mac for the next hop \
                 or populate the kernel neighbor cache"
            ));
        }
    }
    Ok(neighbors)
}

async fn hyper_read_chunk<T: HyperRead + Unpin>(
    io: &mut T,
    scratch: &mut [u8],
) -> io::Result<usize> {
    poll_fn(|cx| {
        let mut rbuf = HyperReadBuf::new(scratch);
        match Pin::new(&mut *io).poll_read(cx, rbuf.unfilled()) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(rbuf.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

async fn hyper_read_to_eof<T: HyperRead + Unpin>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = vec![0u8; 4096];
    loop {
        let n = hyper_read_chunk(io, &mut scratch).await?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&scratch[..n]);
    }
}

async fn hyper_write_all<T: HyperWrite + Unpin>(io: &mut T, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| Pin::new(&mut *io).poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write zero on upgraded stream",
            ));
        }
        data = &data[n..];
    }
    poll_fn(|cx| Pin::new(&mut *io).poll_flush(cx)).await
}

async fn hyper_shutdown<T: HyperWrite + Unpin>(io: &mut T) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *io).poll_shutdown(cx)).await
}

async fn poll_read_chunk<T: PollRead>(io: &mut T, scratch: &mut [u8]) -> io::Result<ReadStatus> {
    poll_fn(|cx| io.poll_read(cx, scratch)).await
}

async fn poll_read_exact<T: PollRead>(
    io: &mut T,
    len: usize,
    scratch: &mut [u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    out.clear();
    out.reserve(len);
    while out.len() < len {
        let want = (len - out.len()).min(scratch.len());
        match poll_read_chunk(io, &mut scratch[..want]).await? {
            ReadStatus::Bytes(n) => out.extend_from_slice(&scratch[..n]),
            ReadStatus::Eof => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during WebSocket read",
                ));
            }
        }
    }
    Ok(())
}

async fn poll_read_to_eof<T: PollRead>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = vec![0u8; 4096];
    loop {
        match poll_read_chunk(io, &mut scratch).await? {
            ReadStatus::Bytes(n) => out.extend_from_slice(&scratch[..n]),
            ReadStatus::Eof => return Ok(out),
        }
    }
}

async fn poll_write_all<T: PollWrite>(io: &mut T, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = poll_fn(|cx| io.poll_write(cx, data)).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "write zero on upgraded stream",
            ));
        }
        data = &data[n..];
    }
    poll_fn(|cx| io.poll_flush(cx)).await
}

async fn poll_shutdown<T: PollWrite>(io: &mut T) -> io::Result<()> {
    poll_fn(|cx| io.poll_shutdown(cx)).await
}

fn record_served_request(served_reqs: &AtomicU64, expected_total: Option<u64>, done: &AtomicBool) {
    let count = served_reqs.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(exp) = expected_total
        && count >= exp
    {
        done.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
struct ServerHandlerCtx {
    expected_pattern: Bytes,
    verify: bool,
    served_reqs: Arc<AtomicU64>,
    expected_total: Option<u64>,
    done: Arc<AtomicBool>,
    path_tag: &'static str,
    listen_port: u16,
    object_bytes: u64,
    delay: Duration,
}

impl ServerHandlerCtx {
    fn for_worker(
        args: &Args,
        worker_idx: usize,
        expected_pattern: Bytes,
        served_reqs: Arc<AtomicU64>,
        done: Arc<AtomicBool>,
        path_tag: &'static str,
    ) -> Self {
        Self {
            expected_pattern,
            verify: args.verify,
            served_reqs,
            expected_total: args.server_expected_reqs,
            done,
            path_tag,
            listen_port: args.base_port.saturating_add(worker_idx as u16),
            object_bytes: args.size_mb * 1024 * 1024,
            delay: if worker_idx == 0 {
                Duration::from_millis(args.server_delay_q0_ms)
            } else {
                Duration::ZERO
            },
        }
    }

    fn served_on_complete(&self) -> ServedOnComplete {
        ServedOnComplete {
            served_reqs: Arc::clone(&self.served_reqs),
            expected_total: self.expected_total,
            done: Arc::clone(&self.done),
        }
    }
}

enum ParsedRange {
    None,
    Satisfiable(u64, u64),
    Unsatisfiable,
}

fn parse_query_size(query: Option<&str>, default_size: u64) -> u64 {
    let Some(q) = query else {
        return default_size;
    };
    for pair in q.split('&') {
        if let Some(val) = pair.strip_prefix("size=")
            && let Ok(parsed) = val.parse::<u64>()
            && parsed > 0
        {
            return parsed;
        }
    }
    default_size
}

fn parse_byte_range(headers: &HeaderMap, total: u64) -> ParsedRange {
    let Some(raw) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) else {
        return ParsedRange::None;
    };
    let Some(spec) = raw.strip_prefix("bytes=") else {
        return ParsedRange::Unsatisfiable;
    };
    let Some((s, e)) = spec.split_once('-') else {
        return ParsedRange::Unsatisfiable;
    };
    let Ok(first) = s.parse::<u64>() else {
        return ParsedRange::Unsatisfiable;
    };
    let Some(max_last) = total.checked_sub(1) else {
        return ParsedRange::Unsatisfiable;
    };
    if first > max_last {
        return ParsedRange::Unsatisfiable;
    }
    let last = if e.is_empty() {
        max_last
    } else {
        let Ok(parsed_last) = e.parse::<u64>() else {
            return ParsedRange::Unsatisfiable;
        };
        if parsed_last < first {
            return ParsedRange::Unsatisfiable;
        }
        parsed_last.min(max_last)
    };
    ParsedRange::Satisfiable(first, last)
}

fn empty_probe_body() -> ProbeRespBody {
    ProbeRespBody::Full(Full::new(Bytes::new()))
}

fn empty_probe_response() -> Response<ProbeRespBody> {
    Response::new(empty_probe_body())
}

async fn handle_request(
    req: Request<hyper::body::Incoming>,
    ctx: ServerHandlerCtx,
) -> Result<Response<ProbeRespBody>, Infallible> {
    if req.uri().path() == "/ping" {
        record_served_request(&ctx.served_reqs, ctx.expected_total, &ctx.done);
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("x-path", ctx.path_tag)
            .header("x-listen-port", ctx.listen_port.to_string())
            .body(ProbeRespBody::Full(Full::new(Bytes::from_static(
                b"kernel-ok",
            ))))
            .unwrap_or_else(|_| {
                Response::new(ProbeRespBody::Full(Full::new(Bytes::from_static(
                    b"kernel-ok",
                ))))
            });
        return Ok(resp);
    }

    if req.uri().path() == "/object" {
        let total = parse_query_size(req.uri().query(), ctx.object_bytes);
        if req.method() == Method::HEAD {
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, total.to_string())
                .header(header::ETAG, "\"dpdk-probe-v1\"")
                .header("x-path", ctx.path_tag)
                .body(empty_probe_body())
                .unwrap_or_else(|_| empty_probe_response());
            return Ok(resp);
        }
        if !ctx.delay.is_zero() {
            tokio::time::sleep(ctx.delay).await;
        }
        match parse_byte_range(req.headers(), total) {
            ParsedRange::Satisfiable(first, last) => {
                let len = last - first + 1;
                let guard = ctx.served_on_complete();
                let resp = Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(
                        header::CONTENT_RANGE,
                        format!("bytes {first}-{last}/{total}"),
                    )
                    .header(header::CONTENT_LENGTH, len.to_string())
                    .header(header::ETAG, "\"dpdk-probe-v1\"")
                    .header("x-path", ctx.path_tag)
                    .body(ProbeRespBody::Pattern(PatternBody::from_offset(
                        first,
                        len,
                        ctx.expected_pattern,
                        Some(guard),
                    )))
                    .unwrap_or_else(|_| empty_probe_response());
                return Ok(resp);
            }
            ParsedRange::Unsatisfiable => {
                record_served_request(&ctx.served_reqs, ctx.expected_total, &ctx.done);
                let resp = Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(header::CONTENT_RANGE, format!("bytes */{total}"))
                    .header("x-path", ctx.path_tag)
                    .body(empty_probe_body())
                    .unwrap_or_else(|_| empty_probe_response());
                return Ok(resp);
            }
            ParsedRange::None => {
                let guard = ctx.served_on_complete();
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, total.to_string())
                    .header(header::ETAG, "\"dpdk-probe-v1\"")
                    .header("x-path", ctx.path_tag)
                    .body(ProbeRespBody::Pattern(PatternBody::from_offset(
                        0,
                        total,
                        ctx.expected_pattern,
                        Some(guard),
                    )))
                    .unwrap_or_else(|_| empty_probe_response());
                return Ok(resp);
            }
        }
    }

    let is_ws_upgrade = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if is_ws_upgrade {
        let ws_bytes = req
            .headers()
            .get("x-ws-bytes")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1024 * 1024);
        let expected_pattern = ctx.expected_pattern;
        let verify = ctx.verify;
        let served_reqs = ctx.served_reqs;
        let expected_total = ctx.expected_total;
        let done = ctx.done;
        let path_tag = ctx.path_tag;
        tokio::spawn(async move {
            let Ok(mut upgraded) = upgrade::on(req).await else {
                return;
            };
            let mut offset = 0u64;
            let mut ok = true;
            let mut scratch = vec![0u8; 64 * 1024];
            while offset < ws_bytes {
                let want = ((ws_bytes - offset) as usize).min(scratch.len());
                let Ok(n) = hyper_read_chunk(&mut upgraded, &mut scratch[..want]).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let data = &scratch[..n];
                if verify && !verify_pattern(data, offset, &expected_pattern) {
                    ok = false;
                }
                if hyper_write_all(&mut upgraded, data).await.is_err() {
                    return;
                }
                offset += n as u64;
            }
            let Ok(tail) = hyper_read_to_eof(&mut upgraded).await else {
                return;
            };
            let trailer: &[u8] = if ok && tail.is_empty() {
                b"dpdk-ws-bye"
            } else {
                b"dpdk-ws-err"
            };
            let _ = hyper_write_all(&mut upgraded, trailer).await;
            let _ = hyper_shutdown(&mut upgraded).await;
            record_served_request(&served_reqs, expected_total, &done);
        });
        let resp = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("x-path", path_tag)
            .body(empty_probe_body())
            .unwrap_or_else(|_| empty_probe_response());
        return Ok(resp);
    }

    if !ctx.delay.is_zero() {
        tokio::time::sleep(ctx.delay).await;
    }

    let mut body = req.into_body();
    let mut received = 0u64;
    let mut ok = true;
    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if ctx.verify && !verify_pattern(data, received, &ctx.expected_pattern) {
                        ok = false;
                    }
                    received += data.len() as u64;
                }
            }
            Err(_) => {
                ok = false;
                break;
            }
        }
    }

    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_REQUEST
    };
    let summary = format!("ok={ok} bytes={received}");
    record_served_request(&ctx.served_reqs, ctx.expected_total, &ctx.done);
    let resp = Response::builder()
        .status(status)
        .header("x-path", ctx.path_tag)
        .header("x-listen-port", ctx.listen_port.to_string())
        .body(ProbeRespBody::Full(Full::new(Bytes::from(summary))))
        .unwrap_or_else(|_| {
            Response::new(ProbeRespBody::Full(Full::new(Bytes::from_static(b"err"))))
        });
    Ok(resp)
}

struct DpdkWorkerSpec<'a> {
    name: String,
    port: &'a Arc<DpdkPort>,
    queue_id: u16,
    net_cfg: NetConfig,
    poll_mode: PollMode,
    pmd_core: Option<usize>,
    impairment: ImpairmentConfig,
    impair_counters: &'a Arc<ImpairmentCounters>,
}

fn spawn_dpdk_worker(spec: DpdkWorkerSpec<'_>) -> Result<DpdkWorker, String> {
    let flow_hook = spec.port.flow_hook(spec.queue_id, spec.net_cfg.local_ip);
    let q_dev = spec
        .port
        .queue_device(spec.queue_id)
        .map_err(|e| e.to_string())?;
    if spec.impairment.is_enabled() {
        let seed = spec
            .impairment
            .seed
            .wrapping_add((u64::from(spec.queue_id) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let wrapped = ImpairedDevice::new(
            q_dev,
            spec.impairment,
            seed,
            Arc::clone(spec.impair_counters),
        );
        DpdkWorker::spawn(
            spec.name,
            wrapped,
            spec.net_cfg,
            flow_hook,
            spec.poll_mode,
            spec.pmd_core,
        )
        .map_err(|e| e.to_string())
    } else {
        DpdkWorker::spawn(
            spec.name,
            q_dev,
            spec.net_cfg,
            flow_hook,
            spec.poll_mode,
            spec.pmd_core,
        )
        .map_err(|e| e.to_string())
    }
}

async fn serve_kernel_http1_loop(listener: tokio::net::TcpListener, done: Arc<AtomicBool>) {
    loop {
        if done.load(Ordering::Acquire) {
            break;
        }
        let accept_res = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        let Ok(Ok((stream, _))) = accept_res else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            let svc = service_fn(move |_req: Request<hyper::body::Incoming>| async move {
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("x-path", "kernel-tcp")
                    .body(Full::new(Bytes::from_static(b"kernel-ok")))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"kernel-ok"))));
                Ok::<_, Infallible>(resp)
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(HyperIoAdapter::new(stream), svc)
                .await;
        });
    }
}

fn spawn_kernel_fallback_server(
    bind_ip: Ipv4Addr,
    port: u16,
    done: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let std_listener = std::net::TcpListener::bind(SocketAddr::from((bind_ip, port)))
        .map_err(|e| format!("bind kernel fallback TCP {bind_ip}:{port}: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("kernel fallback nonblocking: {e}"))?;
    std::thread::Builder::new()
        .name("kernel-tcp-fallback".to_owned())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let Ok(listener) = tokio::net::TcpListener::from_std(std_listener) else {
                    return;
                };
                serve_kernel_http1_loop(listener, done).await;
            });
        })
        .map_err(|e| format!("spawn kernel fallback thread: {e}"))
}

fn run_server(args: Args) -> Result<(), String> {
    let (_runtime, port) = init_dpdk(&args).map_err(|e| e.to_string())?;
    let neighbors = collect_neighbors(&args)?;
    let tls_acceptor = make_server_tls(&args)?;
    let poll_mode = if args.busy_poll {
        PollMode::BusyPoll
    } else {
        PollMode::default()
    };

    let done = Arc::new(AtomicBool::new(false));
    let served_reqs = Arc::new(AtomicU64::new(0));
    let expected_pattern = build_pattern_chunk(args.chunk_kb * 1024);
    let impair_counters = Arc::new(ImpairmentCounters::default());

    let kernel_thread = if let Some(kport) = args.kernel_fallback_port {
        Some(spawn_kernel_fallback_server(
            args.local_ip,
            kport,
            Arc::clone(&done),
        )?)
    } else {
        None
    };

    let mut workers = Vec::with_capacity(args.workers);
    let mut threads = Vec::with_capacity(args.workers);

    for w in 0..args.workers {
        let q = w as u16;
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.tcp = apply_tcp_cc_and_ecn(net_cfg.tcp, args.cc, args.ecn);
        net_cfg.static_neighbors = neighbors.clone();
        net_cfg.rx_ring_capacity = 8192;
        net_cfg.tx_ring_capacity = 8192;
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let app_core = args.worker_cores.get(w * 2 + 1).copied();
        let worker = spawn_dpdk_worker(DpdkWorkerSpec {
            name: format!("dpdk-tcp-srv-pmd-{w}"),
            port: &port,
            queue_id: q,
            net_cfg,
            poll_mode,
            pmd_core,
            impairment: args.impairment,
            impair_counters: &impair_counters,
        })?;

        let listen_port = args.base_port + q;
        let listener = worker
            .handle()
            .listen_tcp(Some(listen_port))
            .map_err(|e| format!("listen TCP port {listen_port}: {e}"))?;

        let tls_clone = tls_acceptor.clone();
        let proto = args.proto;
        let handler_ctx = ServerHandlerCtx::for_worker(
            &args,
            w,
            expected_pattern.clone(),
            Arc::clone(&served_reqs),
            Arc::clone(&done),
            "dpdk-tcp",
        );
        let done_clone = Arc::clone(&done);

        let handle = std::thread::Builder::new()
            .name(format!("dpdk-tcp-srv-app-{w}"))
            .spawn(move || {
                if let Some(cpu) = app_core {
                    pin_current_thread(cpu);
                }
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    loop {
                        if done_clone.load(Ordering::Acquire) {
                            break;
                        }
                        let accepted =
                            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                                .await;
                        let Ok(Ok((stream, _peer))) = accepted else {
                            continue;
                        };
                        let tls_opt = tls_clone.clone();
                        let ctx_req = handler_ctx.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req| handle_request(req, ctx_req.clone()));
                            serve_hyper_connection(
                                proto,
                                tls_opt,
                                stream,
                                PollHyperIoAdapter::new,
                                TokioIoAdapter::new,
                                svc,
                            )
                            .await;
                        });
                    }
                });
            })
            .map_err(|e| format!("spawn server app thread {w}: {e}"))?;

        workers.push(worker);
        threads.push(handle);
    }

    eprintln!(
        "SERVER_READY proto={} workers={} base_port={} mode={:?} expected_reqs={:?}",
        args.proto.as_str(),
        args.workers,
        args.base_port,
        args.mode,
        args.server_expected_reqs
    );

    if args.server_expected_reqs.is_some() {
        while !done.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(200));
    } else {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    done.store(true, Ordering::Release);
    for w in workers {
        w.shutdown();
    }
    for t in threads {
        let _ = t.join();
    }
    if let Some(kt) = kernel_thread {
        let _ = kt.join();
    }

    if args.impairment.is_enabled() {
        impair_counters.log();
    }
    if let Ok(stats) = port.stats() {
        eprintln!(
            "SERVER_STATS served={} rx_pkts={} tx_pkts={} rx_bytes={} tx_bytes={} \
             imissed={} ierrors={} oerrors={} rx_nombuf={} active_flows={}",
            served_reqs.load(Ordering::Relaxed),
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            port.active_flow_count()
        );
    }
    Ok(())
}

fn run_kernel_server(args: Args) -> Result<(), String> {
    let tls_acceptor = make_server_tls(&args)?;
    let expected_pattern = build_pattern_chunk(args.chunk_kb * 1024);
    let served = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let expected = args.server_expected_reqs;

    let mut std_listeners = Vec::with_capacity(args.workers);
    for w in 0..args.workers {
        let port = args.base_port + w as u16;
        let std_listener = std::net::TcpListener::bind(SocketAddr::from((args.local_ip, port)))
            .map_err(|e| format!("bind kernel TCP {}:{port}: {e}", args.local_ip))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("kernel nonblocking: {e}"))?;
        std_listeners.push(std_listener);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers.clamp(1, 8))
        .enable_all()
        .build()
        .map_err(|e| format!("tokio rt: {e}"))?;

    rt.block_on(async {
        let mut join_set = Vec::with_capacity(std_listeners.len());
        for (w, std_listener) in std_listeners.into_iter().enumerate() {
            let listener = tokio::net::TcpListener::from_std(std_listener)
                .map_err(|e| format!("tokio listener: {e}"))?;
            let tls_clone = tls_acceptor.clone();
            let proto = args.proto;
            let done_c = Arc::clone(&done);
            let handler_ctx = ServerHandlerCtx::for_worker(
                &args,
                w,
                expected_pattern.clone(),
                Arc::clone(&served),
                Arc::clone(&done),
                "kernel-tcp",
            );
            join_set.push(tokio::spawn(async move {
                loop {
                    if done_c.load(Ordering::Acquire) {
                        break;
                    }
                    let accept_res =
                        tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
                    let Ok(Ok((stream, _))) = accept_res else {
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let tls_opt = tls_clone.clone();
                    let ctx_req = handler_ctx.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req| handle_request(req, ctx_req.clone()));
                        serve_hyper_connection(
                            proto,
                            tls_opt,
                            stream,
                            HyperIoAdapter::new,
                            identity,
                            svc,
                        )
                        .await;
                    });
                }
            }));
        }

        eprintln!(
            "KERNEL_READY proto={} ip={} base_port={} workers={} expected_reqs={:?}",
            args.proto.as_str(),
            args.local_ip,
            args.base_port,
            args.workers,
            expected
        );

        if expected.is_some() {
            while !done.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        } else {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }
        done.store(true, Ordering::Release);
        for task in join_set {
            let _ = task.await;
        }
        Ok::<(), String>(())
    })?;
    eprintln!(
        "KERNEL_SERVER_STATS served={}",
        served.load(Ordering::Relaxed)
    );
    Ok(())
}

struct WorkerRunResult {
    worker_id: usize,
    bytes: u64,
    elapsed: Duration,
    finish_offset: Duration,
    dpdk_connects: usize,
    kernel_connects: usize,
}

async fn serve_hyper_connection<Raw, I, T, S>(
    proto: Proto,
    tls_opt: Option<tokio_rustls::TlsAcceptor>,
    raw_io: Raw,
    into_hyper: impl FnOnce(Raw) -> I,
    into_tls: impl FnOnce(Raw) -> T,
    svc: S,
) where
    I: HyperRead + HyperWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::HttpService<hyper::body::Incoming, ResBody = ProbeRespBody> + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    S::Future: Send + 'static,
{
    match (proto, tls_opt) {
        (Proto::Http1, _) => {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(into_hyper(raw_io), svc)
                .await;
        }
        (Proto::Ws, _) => {
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(into_hyper(raw_io), svc)
                .with_upgrades()
                .await;
        }
        (Proto::Https1, Some(acceptor)) => {
            if let Ok(tls_stream) = acceptor.accept(into_tls(raw_io)).await {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(HyperIoAdapter::new(tls_stream), svc)
                    .await;
            }
        }
        (Proto::Http2, Some(acceptor)) => {
            if let Ok(tls_stream) = acceptor.accept(into_tls(raw_io)).await {
                let _ = hyper::server::conn::http2::Builder::new(TokioHyperExecutor)
                    .initial_stream_window_size(16 * 1024 * 1024)
                    .initial_connection_window_size(32 * 1024 * 1024)
                    .serve_connection(HyperIoAdapter::new(tls_stream), svc)
                    .await;
            }
        }
        _ => {}
    }
}

async fn send_upload_stream<C>(
    client: &HttpEngine<TokioRuntime, C>,
    url: &str,
    pattern: &Bytes,
    total_bytes_per_req: u64,
    reqs: usize,
    label: &str,
) -> Result<u64, String>
where
    C: ConnectorSend + Clone + 'static,
{
    let mut sent = 0u64;
    for r in 0..reqs {
        let body = StreamingBody::new(PatternBody::new(total_bytes_per_req, pattern.clone()));
        let resp = client
            .post(url)
            .map_err(|e| format!("req build {label}r{r}: {e}"))?
            .body_stream(body)
            .send()
            .await
            .map_err(|e| format!("req send {label}r{r}: {e}"))?;
        if resp.status() != StatusCode::OK {
            return Err(format!("{label} req {r} bad status {}", resp.status()));
        }
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("resp body {label}r{r}: {e}"))?;
        let expected_body = format!("ok=true bytes={total_bytes_per_req}");
        if body_bytes.as_ref() != expected_body.as_bytes() {
            return Err(format!(
                "{label} req {r} unexpected server summary: {:?}",
                String::from_utf8_lossy(&body_bytes)
            ));
        }
        sent += total_bytes_per_req;
    }
    Ok(sent)
}

async fn send_ws_echo<C>(
    client: &HttpEngine<TokioRuntime, C>,
    spec: &ClientWorkload<'_>,
) -> Result<u64, String>
where
    C: ConnectorSend + Clone + 'static,
{
    let pattern = spec.pattern.as_ref();
    let total_bytes_per_req = spec.total_bytes_per_req;
    let label = spec.label;
    let mut total_echoed = 0u64;
    let mut scratch = vec![0u8; 64 * 1024];
    let mut recv_buf = Vec::with_capacity(64 * 1024);
    for r in 0..spec.reqs {
        let ws_len_val = HeaderValue::from_str(&total_bytes_per_req.to_string())
            .map_err(|e| format!("ws len header: {e}"))?;
        let resp = client
            .get(spec.url)
            .map_err(|e| format!("ws build {label}r{r}: {e}"))?
            .header(
                HeaderName::from_static("connection"),
                HeaderValue::from_static("Upgrade"),
            )
            .header(
                HeaderName::from_static("upgrade"),
                HeaderValue::from_static("websocket"),
            )
            .header(HeaderName::from_static("x-ws-bytes"), ws_len_val)
            .send()
            .await
            .map_err(|e| format!("ws send {label}r{r}: {e}"))?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            return Err(format!("{label} ws {r} bad status {}", resp.status()));
        }
        let mut upgraded = resp
            .upgrade()
            .await
            .map_err(|e| format!("ws upgrade {label}r{r}: {e}"))?;
        let mut offset = 0u64;
        while offset < total_bytes_per_req {
            let take = ((total_bytes_per_req - offset) as usize)
                .min(64 * 1024)
                .min(pattern.len());
            let pos = (offset as usize) % pattern.len();
            let slice_len = take.min(pattern.len() - pos);
            let tx_slice = &pattern[pos..pos + slice_len];
            poll_write_all(&mut upgraded, tx_slice)
                .await
                .map_err(|e| format!("ws write {label}r{r} at {offset}: {e}"))?;
            poll_read_exact(&mut upgraded, slice_len, &mut scratch, &mut recv_buf)
                .await
                .map_err(|e| format!("ws read {label}r{r} at {offset}: {e}"))?;
            if spec.verify && recv_buf.as_slice() != tx_slice {
                return Err(format!("ws echo mismatch {label}r{r} at offset {offset}"));
            }
            offset += slice_len as u64;
        }
        // Half-close write side (`SHUT_WR`) and verify server drains EOF and returns trailer.
        poll_shutdown(&mut upgraded)
            .await
            .map_err(|e| format!("ws shutdown {label}r{r}: {e}"))?;
        let trailer = poll_read_to_eof(&mut upgraded)
            .await
            .map_err(|e| format!("ws trailer {label}r{r}: {e}"))?;
        if trailer.as_slice() != b"dpdk-ws-bye" {
            return Err(format!(
                "{label} ws {r} unexpected half-close trailer: {:?}",
                String::from_utf8_lossy(&trailer)
            ));
        }
        total_echoed += total_bytes_per_req;
    }
    Ok(total_echoed)
}

fn parse_http_url_socket_addr(url: &str) -> Option<SocketAddr> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?;
    authority.parse::<SocketAddr>().ok()
}

fn build_probe_client<C>(
    connector: C,
    tls: Option<aioduct::tls::RustlsConnector>,
    proto: Proto,
    label: &str,
) -> Result<HttpEngine<TokioRuntime, C>, String>
where
    C: ConnectorSend + Clone + 'static,
{
    let mut builder = HttpEngine::<TokioRuntime, _>::builder_with_connector(connector)
        .timeout(Duration::from_secs(120));
    if let Some(tls) = tls {
        builder = builder.tls(tls);
    }
    if proto == Proto::Http2 {
        builder = builder.http2(
            Http2Config::new()
                .initial_stream_window_size(16 * 1024 * 1024)
                .initial_connection_window_size(32 * 1024 * 1024),
        );
    }
    builder
        .build()
        .map_err(|e| format!("build {label} client: {e}"))
}

struct ClientWorkload<'a> {
    proto: Proto,
    url: &'a str,
    pattern: &'a Bytes,
    total_bytes_per_req: u64,
    reqs: usize,
    streams: usize,
    verify: bool,
    label: &'a str,
}

async fn run_client_workload<C>(
    client: &HttpEngine<TokioRuntime, C>,
    spec: &ClientWorkload<'_>,
) -> Result<u64, String>
where
    C: ConnectorSend + Clone + 'static,
{
    if spec.proto == Proto::Ws {
        return send_ws_echo(client, spec).await;
    }
    if spec.proto == Proto::Http2 && spec.streams > 1 {
        let mut join_set = Vec::with_capacity(spec.streams);
        for s in 0..spec.streams {
            let c = client.clone();
            let u = spec.url.to_owned();
            let p = spec.pattern.clone();
            let stream_label = format!("{}s{s}", spec.label);
            let total_bytes = spec.total_bytes_per_req;
            let reqs = spec.reqs;
            join_set.push(tokio::spawn(async move {
                send_upload_stream(&c, &u, &p, total_bytes, reqs, &stream_label).await
            }));
        }
        let mut total = 0u64;
        for task in join_set {
            total += task.await.map_err(|e| format!("join stream task: {e}"))??;
        }
        return Ok(total);
    }
    send_upload_stream(
        client,
        spec.url,
        spec.pattern,
        spec.total_bytes_per_req,
        spec.reqs,
        spec.label,
    )
    .await
}

fn print_client_summary(
    summary_tag: &str,
    proto: Proto,
    workers: usize,
    wall: Duration,
    results: &[WorkerRunResult],
) {
    let total_bytes: u64 = results.iter().map(|r| r.bytes).sum();
    let agg_gbps = (total_bytes as f64 * 8.0) / (wall.as_secs_f64() * 1e9);
    let sum_gbps: f64 = results
        .iter()
        .map(|r| (r.bytes as f64 * 8.0) / (r.elapsed.as_secs_f64() * 1e9))
        .sum();
    let min_finish = results
        .iter()
        .map(|r| r.finish_offset)
        .min()
        .unwrap_or(Duration::ZERO);
    let max_finish = results
        .iter()
        .map(|r| r.finish_offset)
        .max()
        .unwrap_or(Duration::ZERO);
    let skew_ms = max_finish.saturating_sub(min_finish).as_secs_f64() * 1e3;

    for r in results {
        let w_gbps = (r.bytes as f64 * 8.0) / (r.elapsed.as_secs_f64() * 1e9);
        eprintln!(
            "WORKER_{} bytes={} elapsed_ms={:.1} gbps={:.2} dpdk_connects={} kernel_connects={}",
            r.worker_id,
            r.bytes,
            r.elapsed.as_secs_f64() * 1e3,
            w_gbps,
            r.dpdk_connects,
            r.kernel_connects
        );
    }
    eprintln!(
        "{summary_tag} proto={} workers={} total_mb={} wall_ms={:.1} agg_gbps={:.2} sum_gbps={:.2} finish_skew_ms={:.2}",
        proto.as_str(),
        workers,
        total_bytes / (1024 * 1024),
        wall.as_secs_f64() * 1e3,
        agg_gbps,
        sum_gbps,
        skew_ms
    );
}

struct DpdkClientRunEnv<'a> {
    args: &'a Args,
    peer_ip: Ipv4Addr,
    port: &'a Arc<DpdkPort>,
    neighbors: &'a [(Ipv4Addr, MacAddr)],
    client_tls: Option<aioduct::tls::RustlsConnector>,
    dpdk_cidr: Ipv4Cidr,
    poll_mode: PollMode,
}

struct WsRunParams<'a> {
    args: &'a Args,
    peer_ip: Ipv4Addr,
    scheme: &'a str,
    pattern_chunk: &'a Bytes,
    total_bytes: u64,
    chunk_bytes: u64,
    warmup_bytes: u64,
}

async fn execute_ws_upload(
    params: &WsRunParams<'_>,
    dpdk_client: &TokioDpdkClient,
) -> Result<(), String> {
    let args = params.args;
    let peer_ip = params.peer_ip;
    let scheme = params.scheme;
    let pattern_chunk = params.pattern_chunk;
    let total_bytes = params.total_bytes;
    let chunk_bytes = params.chunk_bytes;
    let warmup_bytes = params.warmup_bytes;
    let base_port = args.base_port;
    if warmup_bytes > 0 {
        let warm_items: Vec<usize> = (0..args.workers).collect();
        let pat = pattern_chunk.clone();
        let _ = dpdk_client
            .work_stealing(warm_items)
            .concurrency(args.workers)
            .run(move |shard, _i| {
                let target_port = base_port + shard.shard_index() as u16;
                let url = format!("{scheme}://{peer_ip}:{target_port}/upload");
                let pat = pat.clone();
                async move {
                    send_upload_stream(shard.engine(), &url, &pat, warmup_bytes, 1, "ws-warmup")
                        .await
                }
            })
            .await
            .map_err(|e| format!("ws-upload warmup: {e}"))?;
    }

    let mut parts = Vec::new();
    let mut rem = total_bytes;
    let mut idx = 0usize;
    while rem > 0 {
        let len = rem.min(chunk_bytes);
        parts.push((idx, len));
        rem -= len;
        idx += 1;
    }
    let total_chunks = parts.len();
    let shard_stats: Arc<[(AtomicU64, AtomicU64)]> = (0..args.workers)
        .map(|_| (AtomicU64::new(0), AtomicU64::new(0)))
        .collect();

    let wall_start = Instant::now();
    let pat = pattern_chunk.clone();
    let stats_ref = Arc::clone(&shard_stats);
    let concurrency = args.workers.saturating_mul(args.streams_per_worker);
    let completed = dpdk_client
        .work_stealing(parts)
        .concurrency(concurrency)
        .run_with_retry(
            WorkStealingRetry::default()
                .with_max_retries(2)
                .with_initial_backoff(Duration::from_millis(5)),
            |_: &String| true,
            move |shard, (chunk_idx, len)| {
                let shard_idx = shard.shard_index();
                let target_port = base_port + shard_idx as u16;
                let url = format!("{scheme}://{peer_ip}:{target_port}/upload");
                let pat = pat.clone();
                let stats_ref = Arc::clone(&stats_ref);
                async move {
                    let label = format!("ws-c{chunk_idx}-s{shard_idx}");
                    let sent =
                        send_upload_stream(shard.engine(), &url, &pat, len, 1, &label).await?;
                    if let Some((c, b)) = stats_ref.get(shard_idx) {
                        c.fetch_add(1, Ordering::Relaxed);
                        b.fetch_add(sent, Ordering::Relaxed);
                    }
                    Ok::<u64, String>(sent)
                }
            },
        )
        .await
        .map_err(|e| format!("ws-upload run: {e}"))?;
    let wall = wall_start.elapsed();
    let sent_total: u64 = completed.into_iter().sum();
    if sent_total != total_bytes {
        return Err(format!(
            "ws-upload total mismatch: sent={sent_total} expected={total_bytes}"
        ));
    }
    let st = dpdk_client.stats();
    for s in &st.shards {
        let (c, b) = shard_stats.get(s.shard_index).map_or((0, 0), |(c, b)| {
            (c.load(Ordering::Relaxed), b.load(Ordering::Relaxed))
        });
        eprintln!(
            "SHARD_{} chunks={} bytes={} dpdk_connects={} kernel_connects={} in_flight={}",
            s.shard_index, c, b, s.dpdk_connects, s.kernel_connects, s.in_flight
        );
    }
    let agg_gbps = (sent_total as f64 * 8.0) / (wall.as_secs_f64() * 1e9);
    eprintln!(
        "WS_UPLOAD_SUMMARY proto={} workload={} workers={} concurrency={} total_mb={} chunks={} chunk_mb={} wall_ms={:.1} agg_gbps={:.2} total_in_flight={}",
        args.proto.as_str(),
        args.workload.as_str(),
        args.workers,
        concurrency,
        sent_total / (1024 * 1024),
        total_chunks,
        args.chunk_mb,
        wall.as_secs_f64() * 1e3,
        agg_gbps,
        st.total_in_flight
    );
    Ok(())
}

async fn execute_chunk_download(
    params: &WsRunParams<'_>,
    dpdk_client: &TokioDpdkClient,
) -> Result<(), String> {
    let args = params.args;
    let scheme = params.scheme;
    let pattern_chunk = params.pattern_chunk;
    let total_bytes = params.total_bytes;
    let chunk_bytes = params.chunk_bytes;
    let warmup_bytes = params.warmup_bytes;
    let base_port = args.base_port;
    let object_host = &args.object_host;
    if warmup_bytes > 0 {
        let warm_url = format!("{scheme}://{object_host}:{base_port}/object?size={warmup_bytes}");
        let mut warm_buf = Vec::new();
        let _ = dpdk_client
            .chunk_download(&warm_url)
            .chunks(args.workers)
            .concurrency(args.workers)
            .no_decompression()
            .download_into(&mut warm_buf)
            .await
            .map_err(|e| format!("chunk-download warmup: {e}"))?;
    }

    let url = format!("{scheme}://{object_host}:{base_port}/object?size={total_bytes}");
    let expected_chunks = total_bytes.div_ceil(chunk_bytes);
    let concurrency = args.workers.saturating_mul(args.streams_per_worker);

    let (downloaded, wall, verified) = match args.download_mode {
        DownloadMode::Vec => {
            let total_usize = usize::try_from(total_bytes)
                .map_err(|_| format!("size {total_bytes} exceeds usize"))?;
            // Pre-fault destination buffer with a non-zero byte (avoiding `calloc` lazy
            // zero-page mappings) so the timed window measures transport & work-stealing
            // reassembly rather than first-touch OS page faults.
            let mut out_buf = vec![1u8; total_usize];
            out_buf.clear();

            let wall_start = Instant::now();
            let downloaded = dpdk_client
                .chunk_download(&url)
                .chunk_bytes(chunk_bytes)
                .concurrency(concurrency)
                .no_decompression()
                .download_into(&mut out_buf)
                .await
                .map_err(|e| format!("chunk-download failed: {e}"))?;
            let wall = wall_start.elapsed();
            if downloaded != total_bytes || out_buf.len() != total_usize {
                return Err(format!(
                    "chunk-download size mismatch: got={downloaded} buf={} expected={total_bytes}",
                    out_buf.len()
                ));
            }
            let verified = !args.verify || verify_pattern(&out_buf, 0, pattern_chunk);
            (downloaded, wall, verified)
        }
        DownloadMode::Chunks => {
            let wall_start = Instant::now();
            let res = dpdk_client
                .chunk_download(&url)
                .chunk_bytes(chunk_bytes)
                .concurrency(concurrency)
                .no_decompression()
                .download_chunks()
                .await
                .map_err(|e| format!("chunk-download(chunks) failed: {e}"))?;
            let wall = wall_start.elapsed();
            if res.total_size != total_bytes {
                return Err(format!(
                    "chunk-download(chunks) size mismatch: got={} expected={total_bytes}",
                    res.total_size
                ));
            }
            let mut cursor = 0u64;
            let mut verified = true;
            for ch in &res.chunks {
                if ch.offset != cursor {
                    return Err(format!(
                        "chunk-download(chunks) offset gap: got={} expected={cursor}",
                        ch.offset
                    ));
                }
                if args.verify && !verify_pattern(&ch.data, ch.offset, pattern_chunk) {
                    verified = false;
                }
                cursor += ch.data.len() as u64;
            }
            if cursor != total_bytes {
                return Err(format!(
                    "chunk-download(chunks) total chunk bytes mismatch: got={cursor} expected={total_bytes}"
                ));
            }
            (res.total_size, wall, verified)
        }
        DownloadMode::Sink => {
            let sink = Arc::new(VerifyChunkSink::new(
                pattern_chunk.clone(),
                args.verify,
                total_bytes,
                chunk_bytes,
            ));
            let wall_start = Instant::now();
            let downloaded = dpdk_client
                .chunk_download(&url)
                .chunk_bytes(chunk_bytes)
                .concurrency(concurrency)
                .no_decompression()
                .download_to_sink(Arc::clone(&sink))
                .await
                .map_err(|e| format!("chunk-download(sink) failed: {e}"))?;
            let wall = wall_start.elapsed();
            if downloaded != total_bytes {
                return Err(format!(
                    "chunk-download(sink) size mismatch: got={downloaded} expected={total_bytes}"
                ));
            }
            let verified = sink.verify_complete()?;
            (downloaded, wall, verified)
        }
    };
    if !verified {
        return Err("chunk-download payload pattern verification failed".to_owned());
    }
    let st = dpdk_client.stats();
    for s in &st.shards {
        eprintln!(
            "SHARD_{} rx_bytes={} tx_bytes={} dpdk_connects={} kernel_connects={} in_flight={}",
            s.shard_index,
            s.tcp_stats.total_rx_bytes,
            s.tcp_stats.total_tx_bytes,
            s.dpdk_connects,
            s.kernel_connects,
            s.in_flight
        );
    }
    let agg_gbps = (downloaded as f64 * 8.0) / (wall.as_secs_f64() * 1e9);
    eprintln!(
        "CHUNK_DOWNLOAD_SUMMARY proto={} workload={} mode={} workers={} concurrency={} total_mb={} chunks={} chunk_mb={} wall_ms={:.1} agg_gbps={:.2} verified={} total_in_flight={}",
        args.proto.as_str(),
        args.workload.as_str(),
        args.download_mode.as_str(),
        args.workers,
        concurrency,
        downloaded / (1024 * 1024),
        expected_chunks,
        args.chunk_mb,
        wall.as_secs_f64() * 1e3,
        agg_gbps,
        verified,
        st.total_in_flight
    );
    Ok(())
}

#[derive(Clone, Default)]
struct DiscoveryObserver {
    events: Arc<Mutex<Vec<EndpointEventKind>>>,
}

impl DiscoveryObserver {
    fn added_count(&self, addr: SocketAddr) -> usize {
        self.events
            .lock()
            .iter()
            .filter(|k| matches!(k, EndpointEventKind::MemberAdded(id) if id.address == addr))
            .count()
    }

    fn removed_count(&self, addr: SocketAddr) -> usize {
        self.events
            .lock()
            .iter()
            .filter(|k| matches!(k, EndpointEventKind::MemberRemoved(id) if id.address == addr))
            .count()
    }

    fn count(&self) -> usize {
        self.events.lock().len()
    }
}

impl Observer for DiscoveryObserver {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = NoopConnectionObservation;

    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::EMPTY, NoopConnectionObservation)
    }

    fn endpoint_interest(&self) -> Interest {
        Interest::ENDPOINT_DISCOVERY
    }

    fn on_endpoint_event(&self, event: &EndpointEvent<'_>) {
        self.events.lock().push(event.kind);
    }
}

fn run_discovery_drain_client(env: DpdkClientRunEnv<'_>) -> Result<(), String> {
    let args = env.args;
    if args.workers < 2 {
        return Err(
            "discovery-drain requires --workers >= 2 (pod-a on base_port, pod-b on base_port + 1)"
                .to_owned(),
        );
    }
    let pod_b_port = args
        .base_port
        .checked_add(1)
        .ok_or_else(|| "discovery-drain requires --base-port < 65535".to_owned())?;
    let peer_ip = env.peer_ip;
    let slices = split_port_range(args.client_port_start..=args.client_port_end, args.workers)
        .map_err(|e| e.to_string())?;
    let total_bytes = args.size_mb * 1024 * 1024;
    let pattern_chunk = build_pattern_chunk(args.chunk_kb * 1024);
    let scheme = if args.proto.uses_tls() {
        "https"
    } else {
        "http"
    };

    let impair_counters = Arc::new(ImpairmentCounters::default());
    let mut workers = Vec::with_capacity(args.workers);
    for (w, slice) in slices.into_iter().enumerate() {
        let q = w as u16;
        let target_port = args.base_port.saturating_add(q);
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.tcp = apply_tcp_cc_and_ecn(net_cfg.tcp, args.cc, args.ecn);
        if args.port_spread {
            let (offset, stride) = balanced_port_spread_for_dst(slice.clone(), w, target_port);
            net_cfg.tcp = net_cfg.tcp.with_ephemeral_port_spread(offset, stride);
        }
        net_cfg.ephemeral_ports = slice;
        net_cfg.static_neighbors = env.neighbors.to_vec();
        net_cfg.rx_ring_capacity = 4096;
        net_cfg.tx_ring_capacity = 4096;
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let worker = spawn_dpdk_worker(DpdkWorkerSpec {
            name: format!("dpdk-disc-cli-pmd-{w}"),
            port: env.port,
            queue_id: q,
            net_cfg,
            poll_mode: env.poll_mode,
            pmd_core,
            impairment: args.impairment,
            impair_counters: &impair_counters,
        })?;
        workers.push(worker);
    }

    let pod_a = SocketAddr::from((peer_ip, args.base_port));
    let pod_b = SocketAddr::from((peer_ip, pod_b_port));
    let service_host = args.object_host.clone();
    let directory = DpdkEndpointDirectory::new();
    directory
        .replace_service_with_ttl(
            &service_host,
            [DpdkEndpoint::dpdk(pod_a)],
            Some(Duration::from_millis(50)),
        )
        .map_err(|e| format!("register pod-a: {e}"))?;

    let observer = DiscoveryObserver::default();
    let proto = args.proto;
    let tls_for_builder = env.client_tls;
    let dpdk_client: DpdkClient<TokioRuntime, TokioTcpConnector, DiscoveryObserver> =
        DpdkClientBuilder::from_workers(workers, TokioTcpConnector)
            .endpoint_directory(directory.clone())
            .client_side_load_balancing(
                ClientSideLoadBalancingConfig::default()
                    .refresh_interval(Duration::from_millis(50))
                    .min_refresh_interval(Duration::from_millis(50)),
            )
            .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
            .observer(observer.clone())
            .configure_engine(move |mut b| {
                b = b.timeout(Duration::from_secs(30));
                if let Some(tls) = tls_for_builder.clone() {
                    b = b.tls(tls);
                }
                if proto == Proto::Http2 {
                    b = b.http2(
                        Http2Config::new()
                            .initial_stream_window_size(16 * 1024 * 1024)
                            .initial_connection_window_size(32 * 1024 * 1024),
                    );
                }
                b
            })
            .build()
            .map_err(|e| format!("build discovery DpdkClient: {e}"))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers.max(2))
        .enable_all()
        .build()
        .map_err(|e| format!("tokio rt: {e}"))?;

    let kernel_addr = match args.hybrid_kernel_url.as_deref() {
        Some(url) => Some(parse_http_url_socket_addr(url).ok_or_else(|| {
            format!("invalid --hybrid-kernel-url `{url}`: expected http://IP:PORT/...")
        })?),
        None => None,
    };
    let result = rt.block_on(async {
        let ping_url = format!("{scheme}://{service_host}:{}/ping", args.base_port);
        let upload_url = format!("{scheme}://{service_host}:{}/upload", args.base_port);

        let shard_count = dpdk_client.shard_count();

        // 1. Warmup every shard explicitly on Pod A so every shard starts discovery independently.
        for shard_idx in 0..shard_count {
            let lease = dpdk_client
                .checkout_shard(shard_idx)
                .map_err(|e| format!("warmup shard {shard_idx}: {e}"))?;
            let resp = lease
                .get(&ping_url)
                .map_err(|e| format!("warmup req: {e}"))?
                .send()
                .await
                .map_err(|e| format!("warmup send: {e}"))?;
            let port_hdr = resp
                .headers()
                .get("x-listen-port")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let _ = resp.bytes().await.map_err(|e| format!("warmup body: {e}"))?;
            if port_hdr != pod_a.port().to_string() {
                return Err(format!(
                    "expected warmup on pod-a ({}), got x-listen-port={port_hdr}",
                    pod_a.port()
                ));
            }
        }
        if observer.added_count(pod_a) < shard_count {
            return Err(format!(
                "observer recorded {} MemberAdded events for pod-a, expected >= {shard_count}",
                observer.added_count(pod_a)
            ));
        }

        // 2. Launch in-flight large upload to Pod A, then roll service to Pod B concurrently.
        let upload_client = dpdk_client.clone();
        let upload_pat = pattern_chunk.clone();
        let upload_url_clone = upload_url.clone();
        let upload_started = Arc::new(tokio::sync::Notify::new());
        let upload_started_notify = Arc::clone(&upload_started);
        let upload_done = Arc::new(AtomicBool::new(false));
        let upload_done_flag = Arc::clone(&upload_done);
        let in_flight_upload = tokio::spawn(async move {
            let lease = upload_client
                .checkout()
                .map_err(|e| format!("checkout for upload: {e}"))?;
            let body = StreamingBody::new(PatternBody::new(total_bytes, upload_pat));
            upload_started_notify.notify_one();
            let resp = lease
                .post(&upload_url_clone)
                .map_err(|e| format!("upload req: {e}"))?
                .body_stream(body)
                .send()
                .await
                .map_err(|e| format!("upload send: {e}"))?;
            let status = resp.status();
            let port_hdr = resp
                .headers()
                .get("x-listen-port")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let resp_body = resp
                .bytes()
                .await
                .map_err(|e| format!("upload body: {e}"))?;
            upload_done_flag.store(true, Ordering::Release);
            Ok::<_, String>((status, port_hdr, resp_body))
        });

        upload_started.notified().await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let rolled_while_in_flight = !upload_done.load(Ordering::Acquire);
        if !rolled_while_in_flight {
            return Err(
                "upload finished before rolling update ran; increase --size-mb or --server-delay-q0-ms"
                    .to_owned(),
            );
        }
        directory
            .replace_service_with_ttl(
                &service_host,
                [DpdkEndpoint::dpdk(pod_b)],
                Some(Duration::from_millis(50)),
            )
            .map_err(|e| format!("roll to pod-b: {e}"))?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while observer.removed_count(pod_a) < shard_count
            || observer.added_count(pod_b) < shard_count
        {
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for all {shard_count} shards to roll (removed={}, added={})",
                    observer.removed_count(pod_a),
                    observer.added_count(pod_b)
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 3. New requests after MemberRemoved must land exclusively on Pod B.
        for _ in 0..6 {
            let resp = dpdk_client
                .get(&ping_url)
                .map_err(|e| format!("post-roll req: {e}"))?
                .send()
                .await
                .map_err(|e| format!("post-roll send: {e}"))?;
            let port_hdr = resp
                .headers()
                .get("x-listen-port")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let _ = resp
                .bytes()
                .await
                .map_err(|e| format!("post-roll body: {e}"))?;
            if port_hdr != pod_b.port().to_string() {
                return Err(format!(
                    "expected post-roll traffic on pod-b ({}), got x-listen-port={port_hdr}",
                    pod_b.port()
                ));
            }
        }

        // 4. Verify in-flight large upload on Pod A drained with 200 OK and verified payload.
        let (up_status, up_port, up_body) = in_flight_upload
            .await
            .map_err(|e| format!("join in-flight upload: {e}"))??;
        let expected_summary = format!("ok=true bytes={total_bytes}");
        if up_status != StatusCode::OK
            || up_port != pod_a.port().to_string()
            || up_body.as_ref() != expected_summary.as_bytes()
        {
            return Err(format!(
                "in-flight upload drain failed: status={up_status} port={up_port} expected_port={} body={}",
                pod_a.port(),
                String::from_utf8_lossy(&up_body)
            ));
        }

        // 5. Optional mixed DPDK + kernel service and kill-switch graceful rotation.
        let mut mixed_dpdk = 0usize;
        let mut mixed_kernel = 0usize;
        let mut rotated_shards = 0usize;
        if let Some(kaddr) = kernel_addr {
            directory
                .replace_service_with_ttl(
                    &service_host,
                    [DpdkEndpoint::dpdk(pod_b), DpdkEndpoint::kernel(kaddr)],
                    Some(Duration::from_millis(50)),
                )
                .map_err(|e| format!("set mixed endpoints: {e}"))?;
            let mix_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while (mixed_dpdk == 0 || mixed_kernel == 0)
                && tokio::time::Instant::now() < mix_deadline
            {
                let resp = dpdk_client
                    .get(&ping_url)
                    .map_err(|e| format!("mixed req: {e}"))?
                    .send()
                    .await
                    .map_err(|e| format!("mixed send: {e}"))?;
                let path = resp
                    .headers()
                    .get("x-path")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let _ = resp.bytes().await.map_err(|e| format!("mixed body: {e}"))?;
                if path == "dpdk-tcp" {
                    mixed_dpdk += 1;
                } else if path == "kernel-tcp" {
                    mixed_kernel += 1;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            if mixed_dpdk == 0 || mixed_kernel == 0 {
                return Err(format!(
                    "mixed service did not balance both paths: dpdk={mixed_dpdk} kernel={mixed_kernel}"
                ));
            }

            // Keep `kaddr` explicitly tagged as `EndpointTransport::Dpdk` so this proves
            // `set_dpdk_enabled(false)` itself overrides DPDK routing onto the OS kernel path.
            directory.set_dpdk_enabled(false);
            directory
                .replace_service_with_ttl(
                    &service_host,
                    [DpdkEndpoint::dpdk(kaddr)],
                    Some(Duration::from_millis(50)),
                )
                .map_err(|e| format!("kill-switch endpoint update: {e}"))?;
            let rotate_client = dpdk_client.clone();
            rotated_shards = tokio::task::spawn_blocking(move || rotate_client.rotate_all_shards())
                .await
                .map_err(|e| format!("join rotate_all_shards: {e}"))?
                .map_err(|e| format!("rotate_all_shards: {e}"))?;
            if rotated_shards != shard_count {
                return Err(format!(
                    "expected rotate_all_shards to rotate {shard_count} shards, got {rotated_shards}"
                ));
            }
            let resp = dpdk_client
                .get(&ping_url)
                .map_err(|e| format!("kill-switch req: {e}"))?
                .send()
                .await
                .map_err(|e| format!("kill-switch send: {e}"))?;
            let path = resp
                .headers()
                .get("x-path")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let _ = resp
                .bytes()
                .await
                .map_err(|e| format!("kill-switch body: {e}"))?;
            if path != "kernel-tcp" {
                return Err(format!(
                    "expected kernel-tcp after kill-switch rotation, got x-path={path}"
                ));
            }
        }

        let st = dpdk_client.stats();
        eprintln!(
            "DISCOVERY_DRAIN_SUMMARY proto={} workers={} in_flight_upload_mb={} in_flight_port={} \
             rolled_while_in_flight={} mixed_dpdk={} mixed_kernel={} rotated_shards={} \
             observer_events={} dpdk_connects={} kernel_connects={} rehashes={}",
            args.proto.as_str(),
            args.workers,
            args.size_mb,
            up_port,
            rolled_while_in_flight,
            mixed_dpdk,
            mixed_kernel,
            rotated_shards,
            observer.count(),
            st.total_dpdk_connects,
            st.total_kernel_connects,
            st.total_rehashes,
        );
        Ok::<(), String>(())
    });

    drop(rt);
    dpdk_client.shutdown();

    let active_flows = env.port.active_flow_count();
    if let Ok(stats) = env.port.stats() {
        eprintln!(
            "CLIENT_STATS rx_pkts={} tx_pkts={} rx_bytes={} tx_bytes={} \
             imissed={} ierrors={} oerrors={} rx_nombuf={} active_flows={}",
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            active_flows
        );
    }
    if active_flows != 0 {
        return Err(format!(
            "rte_flow leak detected after discovery-drain shutdown: active_flows={active_flows}"
        ));
    }

    result
}

fn run_work_stealing_client(env: DpdkClientRunEnv<'_>) -> Result<(), String> {
    let args = env.args;
    let peer_ip = env.peer_ip;
    let slices = split_port_range(args.client_port_start..=args.client_port_end, args.workers)
        .map_err(|e| e.to_string())?;
    let total_bytes = args.size_mb * 1024 * 1024;
    let chunk_bytes = (args.chunk_mb * 1024 * 1024).min(total_bytes);
    let warmup_bytes = args.warmup_mb * 1024 * 1024;
    let pattern_chunk = build_pattern_chunk(args.chunk_kb * 1024);
    let scheme = if args.proto.uses_tls() {
        "https"
    } else {
        "http"
    };

    let impair_counters = Arc::new(ImpairmentCounters::default());
    let mut workers = Vec::with_capacity(args.workers);
    for (w, slice) in slices.into_iter().enumerate() {
        let q = w as u16;
        let target_port = args.base_port + q;
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.tcp = apply_tcp_cc_and_ecn(net_cfg.tcp, args.cc, args.ecn);
        if args.port_spread {
            let (offset, stride) = balanced_port_spread_for_dst(slice.clone(), w, target_port);
            net_cfg.tcp = net_cfg.tcp.with_ephemeral_port_spread(offset, stride);
        }
        net_cfg.ephemeral_ports = slice;
        net_cfg.static_neighbors = env.neighbors.to_vec();
        net_cfg.rx_ring_capacity = 8192;
        net_cfg.tx_ring_capacity = 8192;
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let worker = spawn_dpdk_worker(DpdkWorkerSpec {
            name: format!("dpdk-ws-cli-pmd-{w}"),
            port: env.port,
            queue_id: q,
            net_cfg,
            poll_mode: env.poll_mode,
            pmd_core,
            impairment: args.impairment,
            impair_counters: &impair_counters,
        })?;
        workers.push(worker);
    }

    let shard_cursor = AtomicU64::new(0);
    let worker_count = args.workers;
    let base_port = args.base_port;
    let object_host = args.object_host.clone();
    let proto = args.proto;
    let tls_for_builder = env.client_tls;

    let dpdk_client: TokioDpdkClient = DpdkClientBuilder::from_workers(workers, TokioTcpConnector)
        .dpdk_cidrs(vec![env.dpdk_cidr])
        .ecmp_rehash(EcmpRehashConfig::default().with_enabled(false))
        .configure_engine(move |mut b| {
            let idx = (shard_cursor.fetch_add(1, Ordering::Relaxed) as usize) % worker_count;
            let mut resolver = StaticResolver::new(None);
            resolver.add(
                object_host.clone(),
                vec![SocketAddr::from((peer_ip, base_port + idx as u16))],
            );
            b = b.timeout(Duration::from_secs(120)).resolver(resolver);
            if let Some(tls) = tls_for_builder.clone() {
                b = b.tls(tls);
            }
            if proto == Proto::Http2 {
                b = b.http2(
                    Http2Config::new()
                        .initial_stream_window_size(16 * 1024 * 1024)
                        .initial_connection_window_size(32 * 1024 * 1024),
                );
            }
            b
        })
        .build()
        .map_err(|e| format!("build DpdkClient: {e}"))?;

    let app_cores = args.worker_cores.clone();
    let app_thread_idx = AtomicU64::new(0);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers.max(2))
        .on_thread_start(move || {
            let idx = app_thread_idx.fetch_add(1, Ordering::Relaxed) as usize;
            if let Some(&cpu) = app_cores.get(idx * 2 + 1) {
                pin_current_thread(cpu);
            }
        })
        .enable_all()
        .build()
        .map_err(|e| format!("tokio multi-thread rt: {e}"))?;

    let params = WsRunParams {
        args,
        peer_ip,
        scheme,
        pattern_chunk: &pattern_chunk,
        total_bytes,
        chunk_bytes,
        warmup_bytes,
    };
    let result = rt.block_on(async {
        match args.workload {
            Workload::WsUpload => execute_ws_upload(&params, &dpdk_client).await,
            Workload::ChunkDownload => execute_chunk_download(&params, &dpdk_client).await,
            Workload::Upload | Workload::DiscoveryDrain => {
                Err("unexpected workload in work-stealing runner".into())
            }
        }
    });

    drop(rt);
    dpdk_client.shutdown();

    if args.impairment.is_enabled() {
        impair_counters.log();
    }
    if let Ok(stats) = env.port.stats() {
        eprintln!(
            "CLIENT_STATS rx_pkts={} tx_pkts={} rx_bytes={} tx_bytes={} \
             imissed={} ierrors={} oerrors={} rx_nombuf={} active_flows={}",
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            env.port.active_flow_count()
        );
    }

    result
}

fn run_client(args: Args) -> Result<(), String> {
    if args.workload != Workload::Upload && args.proto == Proto::Ws {
        return Err(
            "--proto ws is not supported with --workload ws-upload, chunk-download, or discovery-drain".into(),
        );
    }
    if args.workload == Workload::Upload
        && args.streams_per_worker > 1
        && args.proto != Proto::Http2
    {
        return Err("--streams > 1 is only supported with --proto http2".to_owned());
    }
    let peer_ip = args
        .peer_ip
        .ok_or_else(|| "client role requires --peer-ip".to_owned())?;
    let (_runtime, port) = init_dpdk(&args).map_err(|e| e.to_string())?;
    let neighbors = collect_neighbors(&args)?;
    let client_tls = make_client_tls(&args)?;
    let dpdk_cidr = match args.dpdk_cidr {
        Some(cidr) => cidr,
        None => Ipv4Cidr::new(args.local_ip, args.prefix_len).map_err(|e| e.to_string())?,
    };
    let poll_mode = if args.busy_poll {
        PollMode::BusyPoll
    } else {
        PollMode::default()
    };

    if args.workload == Workload::DiscoveryDrain {
        return run_discovery_drain_client(DpdkClientRunEnv {
            args: &args,
            peer_ip,
            port: &port,
            neighbors: &neighbors,
            client_tls,
            dpdk_cidr,
            poll_mode,
        });
    }
    if args.workload != Workload::Upload {
        return run_work_stealing_client(DpdkClientRunEnv {
            args: &args,
            peer_ip,
            port: &port,
            neighbors: &neighbors,
            client_tls,
            dpdk_cidr,
            poll_mode,
        });
    }

    let slices = split_port_range(args.client_port_start..=args.client_port_end, args.workers)
        .map_err(|e| e.to_string())?;
    let total_bytes_per_req = args.size_mb * 1024 * 1024;
    let warmup_bytes = args.warmup_mb * 1024 * 1024;
    let pattern_chunk = build_pattern_chunk(args.chunk_kb * 1024);
    let scheme = if args.proto.uses_tls() {
        "https"
    } else {
        "http"
    };

    let (ready_tx, ready_rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>();
    let mut workers = Vec::with_capacity(args.workers);
    let mut handles = Vec::with_capacity(args.workers);
    let impair_counters = Arc::new(ImpairmentCounters::default());
    let base_instant = Instant::now();

    for (w, slice) in slices.into_iter().enumerate() {
        let q = w as u16;
        let target_port = args.base_port + q;
        let mut net_cfg = NetConfig::new(args.local_ip, args.prefix_len, args.gateway);
        net_cfg.tcp = apply_tcp_cc_and_ecn(net_cfg.tcp, args.cc, args.ecn);
        if args.port_spread {
            let (offset, stride) = balanced_port_spread_for_dst(slice.clone(), w, target_port);
            net_cfg.tcp = net_cfg.tcp.with_ephemeral_port_spread(offset, stride);
        }
        net_cfg.ephemeral_ports = slice;
        net_cfg.static_neighbors = neighbors.clone();
        net_cfg.rx_ring_capacity = 8192;
        net_cfg.tx_ring_capacity = 8192;
        let pmd_core = args.worker_cores.get(w * 2).copied();
        let app_core = args.worker_cores.get(w * 2 + 1).copied();
        let worker = spawn_dpdk_worker(DpdkWorkerSpec {
            name: format!("dpdk-tcp-cli-pmd-{w}"),
            port: &port,
            queue_id: q,
            net_cfg,
            poll_mode,
            pmd_core,
            impairment: args.impairment,
            impair_counters: &impair_counters,
        })?;

        let worker_handle = worker.handle();
        let tls_clone = client_tls.clone();
        let ready = ready_tx.clone();
        let reqs = args.requests_per_worker;
        let streams = args.streams_per_worker;
        let proto = args.proto;
        let verify = args.verify;
        let pat_clone = pattern_chunk.clone();
        let hybrid_url = if w == 0 {
            args.hybrid_kernel_url.clone()
        } else {
            None
        };

        let handle = std::thread::Builder::new()
            .name(format!("dpdk-tcp-cli-app-{w}"))
            .spawn(move || -> Result<WorkerRunResult, String> {
                if let Some(cpu) = app_core {
                    pin_current_thread(cpu);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("tokio rt: {e}"))?;
                rt.block_on(async move {
                    let kernel_exclude = hybrid_url
                        .as_deref()
                        .and_then(parse_http_url_socket_addr);
                    let connector = if let Some(excluded) = kernel_exclude {
                        HybridTcpConnector::with_predicate(
                            worker_handle,
                            TokioTcpConnector,
                            move |addr| {
                                addr != excluded
                                    && matches!(addr, SocketAddr::V4(v4) if dpdk_cidr.contains(*v4.ip()))
                            },
                        )
                    } else {
                        HybridTcpConnector::new(
                            worker_handle,
                            TokioTcpConnector,
                            vec![dpdk_cidr],
                        )
                    };
                    let client = build_probe_client(
                        connector.clone(),
                        tls_clone,
                        proto,
                        &format!("dpdk w{w}"),
                    )?;

                    let url = if proto == Proto::Ws {
                        format!("{scheme}://{peer_ip}:{target_port}/ws")
                    } else {
                        format!("{scheme}://{peer_ip}:{target_port}/upload")
                    };

                    // Optional warmup + same-client kernel fallback outside the timed interval.
                    if warmup_bytes > 0 && proto != Proto::Ws {
                        let _ = send_upload_stream(
                            &client,
                            &url,
                            &pat_clone,
                            warmup_bytes,
                            1,
                            &format!("warmup-w{w}"),
                        )
                        .await?;
                    }

                    if let Some(kurl) = hybrid_url {
                        let kernel_before = connector.kernel_connects();
                        let kresp = client
                            .get(&kurl)
                            .map_err(|e| format!("kernel fallback req: {e}"))?
                            .send()
                            .await
                            .map_err(|e| format!("kernel fallback send: {e}"))?;
                        if kresp.status() != StatusCode::OK {
                            return Err(format!(
                                "kernel fallback bad status {}",
                                kresp.status()
                            ));
                        }
                        let kbody = kresp
                            .bytes()
                            .await
                            .map_err(|e| format!("kernel fallback body: {e}"))?;
                        if kbody.as_ref() != b"kernel-ok" {
                            return Err(format!(
                                "kernel fallback unexpected body len={}",
                                kbody.len()
                            ));
                        }
                        if connector.kernel_connects() <= kernel_before {
                            return Err(format!(
                                "kernel fallback url {kurl} did not route via kernel connector"
                            ));
                        }
                        eprintln!(
                            "HYBRID_KERNEL_FALLBACK_OK url={kurl} dpdk_connects={} kernel_connects={}",
                            connector.dpdk_connects(),
                            connector.kernel_connects()
                        );
                    }

                    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
                    ready
                        .send(go_tx)
                        .map_err(|_| "client startup cancelled".to_owned())?;
                    drop(ready);
                    go_rx
                        .await
                        .map_err(|_| "another worker failed during warmup".to_owned())?;

                    let start = Instant::now();
                    let label = format!("w{w}");
                    let bytes_sent = run_client_workload(
                        &client,
                        &ClientWorkload {
                            proto,
                            url: &url,
                            pattern: &pat_clone,
                            total_bytes_per_req,
                            reqs,
                            streams,
                            verify,
                            label: &label,
                        },
                    )
                    .await?;

                    let elapsed = start.elapsed();
                    let finish_offset = base_instant.elapsed();
                    Ok(WorkerRunResult {
                        worker_id: w,
                        bytes: bytes_sent,
                        elapsed,
                        finish_offset,
                        dpdk_connects: connector.dpdk_connects(),
                        kernel_connects: connector.kernel_connects(),
                    })
                })
            })
            .map_err(|e| format!("spawn client app thread {w}: {e}"))?;

        workers.push(worker);
        handles.push(handle);
    }
    drop(ready_tx);

    let starters: Vec<_> = ready_rx.into_iter().collect();
    let wall_start = Instant::now();
    if starters.len() == args.workers {
        for tx in starters {
            let _ = tx.send(());
        }
    } else {
        drop(starters);
    }

    let mut results = Vec::with_capacity(args.workers);
    for h in handles {
        let res = h
            .join()
            .map_err(|_| "client app thread panicked".to_owned())??;
        results.push(res);
    }
    let wall = wall_start.elapsed();

    for w in workers {
        w.shutdown();
    }

    print_client_summary("CLIENT_SUMMARY", args.proto, args.workers, wall, &results);

    if args.impairment.is_enabled() {
        impair_counters.log();
    }
    if let Ok(stats) = port.stats() {
        eprintln!(
            "CLIENT_STATS rx_pkts={} tx_pkts={} rx_bytes={} tx_bytes={} \
             imissed={} ierrors={} oerrors={} rx_nombuf={} active_flows={}",
            stats.ipackets,
            stats.opackets,
            stats.ibytes,
            stats.obytes,
            stats.imissed,
            stats.ierrors,
            stats.oerrors,
            stats.rx_nombuf,
            port.active_flow_count()
        );
    }
    Ok(())
}

fn run_kernel_client(args: Args) -> Result<(), String> {
    if args.workload != Workload::Upload {
        return Err(
            "--workload ws-upload, chunk-download, and discovery-drain are supported only with the `client` role"
                .to_owned(),
        );
    }
    if args.streams_per_worker > 1 && args.proto != Proto::Http2 {
        return Err("--streams > 1 is only supported with --proto http2".to_owned());
    }
    let peer_ip = args
        .peer_ip
        .ok_or_else(|| "kernel-client role requires --peer-ip".to_owned())?;
    let client_tls = make_client_tls(&args)?;
    let total_bytes_per_req = args.size_mb * 1024 * 1024;
    let warmup_bytes = args.warmup_mb * 1024 * 1024;
    let pattern_chunk = build_pattern_chunk(args.chunk_kb * 1024);
    let scheme = if args.proto.uses_tls() {
        "https"
    } else {
        "http"
    };

    let (ready_tx, ready_rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>();
    let mut handles = Vec::with_capacity(args.workers);
    let base_instant = Instant::now();

    for w in 0..args.workers {
        let tls_clone = client_tls.clone();
        let ready = ready_tx.clone();
        let target_port = args.base_port + w as u16;
        let reqs = args.requests_per_worker;
        let streams = args.streams_per_worker;
        let proto = args.proto;
        let verify = args.verify;
        let pat_clone = pattern_chunk.clone();
        let app_core = args.worker_cores.get(w).copied();

        let handle = std::thread::Builder::new()
            .name(format!("kernel-tcp-cli-app-{w}"))
            .spawn(move || -> Result<WorkerRunResult, String> {
                if let Some(cpu) = app_core {
                    pin_current_thread(cpu);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("tokio rt: {e}"))?;
                rt.block_on(async move {
                    let client = build_probe_client(
                        TokioTcpConnector,
                        tls_clone,
                        proto,
                        &format!("kernel w{w}"),
                    )?;

                    let url = if proto == Proto::Ws {
                        format!("{scheme}://{peer_ip}:{target_port}/ws")
                    } else {
                        format!("{scheme}://{peer_ip}:{target_port}/upload")
                    };

                    if warmup_bytes > 0 && proto != Proto::Ws {
                        let _ = send_upload_stream(
                            &client,
                            &url,
                            &pat_clone,
                            warmup_bytes,
                            1,
                            &format!("kwarmup-w{w}"),
                        )
                        .await?;
                    }

                    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
                    ready
                        .send(go_tx)
                        .map_err(|_| "kernel client startup cancelled".to_owned())?;
                    drop(ready);
                    go_rx
                        .await
                        .map_err(|_| "another kernel worker failed during warmup".to_owned())?;

                    let start = Instant::now();
                    let label = format!("kw{w}");
                    let bytes_sent = run_client_workload(
                        &client,
                        &ClientWorkload {
                            proto,
                            url: &url,
                            pattern: &pat_clone,
                            total_bytes_per_req,
                            reqs,
                            streams,
                            verify,
                            label: &label,
                        },
                    )
                    .await?;

                    let elapsed = start.elapsed();
                    let finish_offset = base_instant.elapsed();
                    Ok(WorkerRunResult {
                        worker_id: w,
                        bytes: bytes_sent,
                        elapsed,
                        finish_offset,
                        dpdk_connects: 0,
                        kernel_connects: 1,
                    })
                })
            })
            .map_err(|e| format!("spawn kernel client app thread {w}: {e}"))?;
        handles.push(handle);
    }
    drop(ready_tx);

    let starters: Vec<_> = ready_rx.into_iter().collect();
    let wall_start = Instant::now();
    if starters.len() == args.workers {
        for tx in starters {
            let _ = tx.send(());
        }
    } else {
        drop(starters);
    }

    let mut results = Vec::with_capacity(args.workers);
    for h in handles {
        let res = h
            .join()
            .map_err(|_| "kernel client app thread panicked".to_owned())??;
        results.push(res);
    }
    let wall = wall_start.elapsed();
    print_client_summary(
        "KERNEL_CLIENT_SUMMARY",
        args.proto,
        args.workers,
        wall,
        &results,
    );
    Ok(())
}

fn main() {
    let res = parse_args().and_then(|args| match args.role {
        Role::Server => run_server(args),
        Role::Client => run_client(args),
        Role::KernelServer => run_kernel_server(args),
        Role::KernelClient => run_kernel_client(args),
    });
    if let Err(err) = res {
        eprintln!("dpdk-tcp-probe error: {err}");
        std::process::exit(1);
    }
}
