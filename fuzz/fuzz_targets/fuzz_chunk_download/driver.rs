use std::cell::{Cell, RefCell};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use aioduct::__fuzz::chunk_download::{
    ChunkDriverMode, DownloadTransport, EngineTransport, LeasedBody,
};
use aioduct::chunk_download::{ChunkDownload, ChunkEngineProvider, ChunkSink};
use aioduct::client::{HttpEngine, HttpEngineBuilder};
use aioduct::error::{AioductError, ChunkDownloadError};
use aioduct::io::{PollRead, PollWrite, ReadStatus};
use aioduct::mode::{
    ChunkDownloadMode, ChunkParallelMode, ChunkSinkMode, ExecutionMode, LocalMode, SendMode,
};
use aioduct::observer::NoopObserver;
use aioduct::retry::RetryConfig;
use aioduct::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, SocketConfig, TransportLifetime,
};
use bytes::Bytes;
use http_body::{Body, SizeHint};

use crate::oracle::parse_range_header;
use crate::runtime::*;
use crate::types::*;

// ── 5. Driver end-to-end fuzzing (chunk_download/driver.rs) ──────────────────

const DRIVER_URL: &str = "http://chunk-fuzz.test/object.bin";
const DRIVER_INVALID_URL: &str = "://invalid url";

struct FuzzTcpTransport<S> {
    stream: S,
    _disposal: FuzzSyncDisposal,
}

struct FuzzSyncDisposal(Option<TransportLifetime>);

impl Drop for FuzzSyncDisposal {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(lifetime) = self.0.take()
        {
            lifetime.finish(Ok(()));
        }
    }
}

impl<S> FuzzTcpTransport<S> {
    fn connected(result: io::Result<S>, lifetime: TransportLifetime) -> io::Result<Self> {
        match result {
            Ok(stream) => Ok(Self {
                stream,
                _disposal: FuzzSyncDisposal(Some(lifetime)),
            }),
            Err(err) => {
                lifetime.finish(Ok(()));
                Err(err)
            }
        }
    }
}

impl<S: PollRead> PollRead for FuzzTcpTransport<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        self.stream.poll_read(cx, buf)
    }
}

impl<S: PollWrite> PollWrite for FuzzTcpTransport<S> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.stream.poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx)
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_shutdown(cx)
    }

    fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.stream.poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

impl<S: SocketConfig> SocketConfig for FuzzTcpTransport<S> {
    fn set_keepalive(
        &self,
        time: Duration,
        interval: Option<Duration>,
        retries: Option<u32>,
    ) -> io::Result<()> {
        self.stream.set_keepalive(time, interval, retries)
    }
}

struct DriverServerState {
    scenario: FuzzDriverScenario,
    get_count: usize,
    failed_once: bool,
    recorded: Vec<RecordedReq>,
}

impl DriverServerState {
    fn validator_header_lines(&self, is_206_part: bool) -> String {
        match self.scenario.server_validator {
            FuzzServerValidator::StrongEtag => format!("ETag: {STRONG_ETAG_V1}\r\n"),
            FuzzServerValidator::StrongLastModified => {
                if is_206_part {
                    String::new()
                } else {
                    format!("Last-Modified: {STRONG_LM_DATE}\r\nDate: {STRONG_DATE_HEADER}\r\n")
                }
            }
            FuzzServerValidator::WeakEtag => "ETag: W/\"weak-v1\"\r\n".to_owned(),
            FuzzServerValidator::Absent => String::new(),
        }
    }

    fn build_http1_response(&mut self, request_bytes: &[u8]) -> Vec<u8> {
        let req = String::from_utf8_lossy(request_bytes);
        let first_line = req.lines().next().unwrap_or("");
        let header_value = |target: &str| {
            req.lines().skip(1).find_map(|line| {
                let (name, val) = line.split_once(':')?;
                name.eq_ignore_ascii_case(target).then(|| val.trim())
            })
        };

        if first_line.starts_with("HEAD ") {
            let range = header_value("range");
            let if_range = header_value("if-range");
            let rec = RecordedReq {
                method: "HEAD",
                range: range.map(str::to_owned),
                if_range: if_range.map(str::to_owned),
                no_decompression: header_value("accept-encoding").is_none(),
            };
            verify_request_invariants(&rec);
            self.recorded.push(rec);

            let accept_ranges = match self.scenario.server_mode {
                FuzzDriverServerMode::FallbackNoRanges => "none",
                _ => "bytes",
            };
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nAccept-Ranges: {accept_ranges}\r\nContent-Length: {}\r\n",
                self.scenario.payload.len()
            );
            out.push_str(&self.validator_header_lines(false));
            out.push_str("Connection: close\r\n\r\n");
            return out.into_bytes();
        }

        let range = header_value("range").map(str::to_owned);
        let if_range = header_value("if-range").map(str::to_owned);
        let no_decompression = header_value("accept-encoding").is_none();
        let rec = RecordedReq {
            method: "GET",
            range: range.clone(),
            if_range: if_range.clone(),
            no_decompression,
        };
        verify_request_invariants(&rec);
        let idx = self.get_count;
        self.get_count += 1;
        self.recorded.push(rec);

        if idx >= MAX_FUZZ_REQUESTS {
            return b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }

        let payload = &self.scenario.payload;
        let replacement = &self.scenario.replacement_payload;

        let Some(ref raw_range) = range else {
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            out.extend_from_slice(payload);
            return out;
        };

        if matches!(
            self.scenario.server_mode,
            FuzzDriverServerMode::ProbeGet416Empty
        ) && idx == 0
        {
            return b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }

        if let FuzzDriverServerMode::FullReplacement {
            trigger_get_idx,
            status_203,
        } = self.scenario.server_mode
            && idx == trigger_get_idx
        {
            let status_line = if status_203 {
                "203 Non-Authoritative Information"
            } else {
                "200 OK"
            };
            let mut out = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nETag: \"fuzz-v2\"\r\nConnection: close\r\n\r\n",
                replacement.len()
            )
            .into_bytes();
            out.extend_from_slice(replacement);
            return out;
        }

        if payload.is_empty() {
            return b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        }

        let Some((start, req_end)) = parse_range_header(raw_range) else {
            return b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        };
        let mut end = req_end.min(payload.len() - 1);
        if let FuzzDriverServerMode::PrefixSubrange { max_part_len } = self.scenario.server_mode {
            let cap = (max_part_len.max(1) as usize).saturating_sub(1);
            end = end.min(start.saturating_add(cap));
        }
        let slice = &payload[start..=end];

        let validator_lines = if matches!(
            self.scenario.server_mode,
            FuzzDriverServerMode::ValidatorMismatchOnPart { trigger_get_idx } if idx == trigger_get_idx
        ) {
            "ETag: \"changed-v9\"\r\n".to_owned()
        } else {
            let is_probe_get_first = self.scenario.probe == FuzzProbe::Get && idx == 0;
            self.validator_header_lines(!is_probe_get_first)
        };

        let header = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\n{validator_lines}Connection: close\r\n\r\n",
            payload.len(),
            slice.len()
        );
        let mut out = header.into_bytes();

        if matches!(
            self.scenario.server_mode,
            FuzzDriverServerMode::TransientTruncatedBody { fail_get_idx } if idx == fail_get_idx
        ) && !self.failed_once
        {
            self.failed_once = true;
            // Truncate body so HTTP/1.1 reports IncompleteMessage, triggering retry.
            out.extend_from_slice(&slice[..slice.len() / 2]);
            return out;
        }
        out.extend_from_slice(slice);
        out
    }
}

struct FuzzRangeStubStream {
    server: Arc<Mutex<DriverServerState>>,
    req_buf: Vec<u8>,
    resp_buf: Vec<u8>,
    resp_offset: usize,
    read_chunk_cap: usize,
    yield_pending_left: u8,
    read_waker: Option<Waker>,
}

impl FuzzRangeStubStream {
    fn new(server: Arc<Mutex<DriverServerState>>, read_chunk_cap: usize, yield_once: bool) -> Self {
        Self {
            server,
            req_buf: Vec::new(),
            resp_buf: Vec::new(),
            resp_offset: 0,
            read_chunk_cap: read_chunk_cap.max(1),
            yield_pending_left: u8::from(yield_once),
            read_waker: None,
        }
    }
}

impl PollRead for FuzzRangeStubStream {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<ReadStatus>> {
        if buf.is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PollRead::poll_read requires a non-empty buffer",
            )));
        }
        if self.resp_buf.is_empty() {
            self.read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if self.yield_pending_left > 0 {
            self.yield_pending_left -= 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let remaining = &self.resp_buf[self.resp_offset..];
        if remaining.is_empty() {
            self.read_waker = None;
            return Poll::Ready(Ok(ReadStatus::Eof));
        }
        let n = remaining.len().min(buf.len()).min(self.read_chunk_cap);
        buf[..n].copy_from_slice(&remaining[..n]);
        self.resp_offset += n;
        Poll::Ready(Ok(ReadStatus::Bytes(n)))
    }
}

impl PollWrite for FuzzRangeStubStream {
    fn poll_write(&mut self, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.req_buf.extend_from_slice(buf);
        if self.resp_buf.is_empty() && self.req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let resp = self
                .server
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .build_http1_response(&self.req_buf);
            self.resp_buf = resp;
            if let Some(waker) = self.read_waker.take() {
                waker.wake();
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl SocketConfig for FuzzRangeStubStream {
    fn set_keepalive(
        &self,
        _time: Duration,
        _interval: Option<Duration>,
        _retries: Option<u32>,
    ) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct SendRangeStubConnector {
    server: Arc<Mutex<DriverServerState>>,
    read_chunk_cap: usize,
    yield_once: bool,
}

impl ConnectorSend for SendRangeStubConnector {
    type Stream = FuzzTcpTransport<FuzzRangeStubStream>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        FuzzTcpTransport::connected(
            Ok(FuzzRangeStubStream::new(
                Arc::clone(&self.server),
                self.read_chunk_cap,
                self.yield_once,
            )),
            lifetime,
        )
    }
}

#[derive(Clone)]
struct LocalRangeStubConnector {
    server: Arc<Mutex<DriverServerState>>,
    read_chunk_cap: usize,
    yield_once: bool,
    _not_send: Rc<()>,
}

impl ConnectorLocal for LocalRangeStubConnector {
    type Stream = FuzzTcpTransport<FuzzRangeStubStream>;

    async fn connect(
        &self,
        _addr: SocketAddr,
        lifetime: TransportLifetime,
    ) -> io::Result<Self::Stream> {
        FuzzTcpTransport::connected(
            Ok(FuzzRangeStubStream::new(
                Arc::clone(&self.server),
                self.read_chunk_cap,
                self.yield_once,
            )),
            lifetime,
        )
    }
}

struct SendLease {
    engine: HttpEngine<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>,
    active: Arc<AtomicUsize>,
}

impl Deref for SendLease {
    type Target = HttpEngine<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

impl Drop for SendLease {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SendCountingProvider {
    engine: HttpEngine<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>,
    active: Arc<AtomicUsize>,
    fail_checkout: bool,
}

impl ChunkEngineProvider<FuzzSendRuntime, SendRangeStubConnector, NoopObserver, SendMode>
    for SendCountingProvider
{
    type Lease = SendLease;

    fn checkout(&self) -> Result<Self::Lease, AioductError> {
        if self.fail_checkout {
            return Err(AioductError::Unsupported("send checkout failed".into()));
        }
        self.active.fetch_add(1, Ordering::AcqRel);
        Ok(SendLease {
            engine: self.engine.clone(),
            active: Arc::clone(&self.active),
        })
    }
}

struct LocalLease {
    engine: HttpEngine<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>,
    active: Rc<Cell<usize>>,
}

impl Deref for LocalLease {
    type Target = HttpEngine<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

impl Drop for LocalLease {
    fn drop(&mut self) {
        self.active.set(self.active.get().saturating_sub(1));
    }
}

struct LocalCountingProvider {
    engine: HttpEngine<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>,
    active: Rc<Cell<usize>>,
    fail_checkout: bool,
}

impl ChunkEngineProvider<FuzzLocalRuntime, LocalRangeStubConnector, NoopObserver, LocalMode>
    for LocalCountingProvider
{
    type Lease = LocalLease;

    fn checkout(&self) -> Result<Self::Lease, AioductError> {
        if self.fail_checkout {
            return Err(AioductError::Unsupported("local checkout failed".into()));
        }
        self.active.set(self.active.get() + 1);
        Ok(LocalLease {
            engine: self.engine.clone(),
            active: Rc::clone(&self.active),
        })
    }
}

struct LocalDriverSink(Rc<RefCell<Vec<u8>>>);

impl ChunkSink for LocalDriverSink {
    fn prepare(&self, total_size: Option<u64>) -> Result<(), AioductError> {
        let mut buf = self.0.borrow_mut();
        buf.clear();
        if let Some(sz) = total_size
            && sz <= MAX_FUZZ_SINK_BYTES
        {
            buf.resize(sz as usize, 0);
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: Bytes) -> Result<(), AioductError> {
        let mut buf = self.0.borrow_mut();
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| {
            AioductError::ChunkDownload(ChunkDownloadError::Sink("offset overflow".into()))
        })?;
        if end > MAX_FUZZ_SINK_BYTES {
            return Err(AioductError::ChunkDownload(ChunkDownloadError::Sink(
                "sink cap".into(),
            )));
        }
        if buf.len() < end as usize {
            buf.resize(end as usize, 0);
        }
        buf[offset as usize..end as usize].copy_from_slice(&data);
        Ok(())
    }
}

struct SimpleLeaseGuard(Arc<AtomicUsize>);

impl Drop for SimpleLeaseGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn verify_leased_body_lifecycle() {
    let active = Arc::new(AtomicUsize::new(0));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    // 1. Full drain releases lease on EOF.
    active.fetch_add(1, Ordering::AcqRel);
    let mut full = LeasedBody::new(
        FuzzBody::from_slice(b"abcdef", 2, false),
        SimpleLeaseGuard(Arc::clone(&active)),
    );
    assert!(!full.is_end_stream());
    let _hint: SizeHint = full.size_hint();
    assert_eq!(active.load(Ordering::Acquire), 1);
    while let Poll::Ready(Some(Ok(_))) = Pin::new(&mut full).poll_frame(&mut cx) {}
    assert_eq!(active.load(Ordering::Acquire), 0);

    // 2. Mid-body error releases lease immediately.
    active.fetch_add(1, Ordering::AcqRel);
    let mut err_body = LeasedBody::new(
        FuzzBody::from_frames(
            vec![Bytes::from_static(b"hi")],
            FuzzBodyFault::FatalOther,
            false,
        ),
        SimpleLeaseGuard(Arc::clone(&active)),
    );
    assert!(matches!(
        Pin::new(&mut err_body).poll_frame(&mut cx),
        Poll::Ready(Some(Ok(_)))
    ));
    assert_eq!(active.load(Ordering::Acquire), 1);
    assert!(matches!(
        Pin::new(&mut err_body).poll_frame(&mut cx),
        Poll::Ready(Some(Err(_)))
    ));
    assert_eq!(active.load(Ordering::Acquire), 0);

    // 3. Early drop releases lease immediately.
    active.fetch_add(1, Ordering::AcqRel);
    let early = LeasedBody::new(
        FuzzBody::from_slice(b"never-drained", 1, false),
        SimpleLeaseGuard(Arc::clone(&active)),
    );
    assert_eq!(active.load(Ordering::Acquire), 1);
    drop(early);
    assert_eq!(active.load(Ordering::Acquire), 0);
}

fn configure_chunk_download<R, C, O, M, P>(
    mut dl: ChunkDownload<R, C, O, M, P>,
    scenario: &FuzzDriverScenario,
) -> ChunkDownload<R, C, O, M, P>
where
    M: ExecutionMode,
{
    dl = dl
        .probe(scenario.probe.into())
        .if_range(scenario.validator_policy.into());
    dl = match scenario.sizing {
        FuzzPartSizing::Chunks(n) => dl.chunks(n.clamp(1, 6)),
        FuzzPartSizing::ChunkBytes(sz) => dl.chunk_bytes(sz.clamp(1, 128)),
    };
    if let Some(c) = scenario.concurrency {
        dl = dl.concurrency(c.clamp(1, 4));
    }
    if let Some(limit) = scenario.max_bytes {
        dl = dl.max_bytes(limit);
    }
    if scenario.max_retries > 0 {
        dl = dl.retry(
            RetryConfig::default()
                .max_retries(scenario.max_retries.min(2))
                .initial_backoff(Duration::from_millis(1))
                .max_backoff(Duration::from_millis(2)),
        );
    }
    if scenario.no_decompression {
        dl = dl.no_decompression();
    }
    dl
}

fn verify_driver_result_bytes(scenario: &FuzzDriverScenario, actual: &[u8]) {
    let valid = actual == scenario.payload.as_slice()
        || (matches!(
            scenario.server_mode,
            FuzzDriverServerMode::FullReplacement { .. }
        ) && actual == scenario.replacement_payload.as_slice())
        || (matches!(scenario.server_mode, FuzzDriverServerMode::ProbeGet416Empty)
            && actual.is_empty());
    assert!(
        valid,
        "driver download returned unexpected bytes (len={})",
        actual.len()
    );
}

fn verify_driver_mode<R, C, M, P>(
    scenario: &FuzzDriverScenario,
    server: &Mutex<DriverServerState>,
    engine: &HttpEngine<R, C, NoopObserver, M>,
    make_provider: impl Fn(bool) -> P,
    active_leases: impl Fn() -> usize,
    make_sink: impl Fn() -> (FuzzInMemorySink, Arc<Mutex<InMemorySinkState>>),
    expected_retry: Option<u32>,
) where
    R: RuntimeCompletion,
    C: Clone + 'static,
    M: ChunkDriverMode<R, C, NoopObserver, P>
        + ChunkDriverMode<R, C, NoopObserver, HttpEngine<R, C, NoopObserver, M>>
        + ChunkDownloadMode<R, C, NoopObserver, P>
        + ChunkDownloadMode<R, C, NoopObserver, HttpEngine<R, C, NoopObserver, M>>
        + ChunkParallelMode<R, C, NoopObserver, P>
        + ChunkParallelMode<R, C, NoopObserver, HttpEngine<R, C, NoopObserver, M>>
        + ChunkSinkMode<R, C, FuzzInMemorySink, NoopObserver, P>
        + ChunkSinkMode<R, C, FuzzInMemorySink, NoopObserver, HttpEngine<R, C, NoopObserver, M>>,
    P: ChunkEngineProvider<R, C, NoopObserver, M>,
    P::Lease: 'static,
{
    let entry = scenario.entry_mask % 4;
    let run_cancel = scenario.cancel_after_polls > 0 && !scenario.payload.is_empty();

    // Direct PolicyCache / EngineTransport checks (before & after checkout, sleep, wall_now).
    let transport = EngineTransport::new(make_provider(false));
    assert!(transport.default_retry().is_none());
    let _ = transport.accept_encoding();
    assert_eq!(transport.wall_now(), FUZZ_WALL_TIME);
    if let Ok(lease) = transport.checkout() {
        assert_eq!(
            transport.default_retry().map(|r| r.max_retries),
            expected_retry
        );
        if scenario.engine_no_decompression {
            assert!(transport.accept_encoding().is_empty());
        }
        drop(lease);
    }
    assert_eq!(active_leases(), 0);
    let _ = block_on_driver_cooperative(transport.sleep(Duration::from_millis(2)));

    // Checkout-failure path on both HEAD and GET probes.
    if scenario.fail_checkout {
        let err = block_on_driver_cooperative(
            configure_chunk_download(
                ChunkDownload::from_provider(make_provider(true), DRIVER_URL),
                scenario,
            )
            .download(),
        );
        assert!(matches!(err, Some(Err(_))));
        assert_eq!(active_leases(), 0);
        return;
    }

    // Invalid URL rejection path (exercises build_head_request / build_get_request Err branch).
    if scenario.entry_mask & 0x10 != 0 {
        let bad = block_on_driver_cooperative(
            configure_chunk_download(
                ChunkDownload::from_provider(make_provider(false), DRIVER_INVALID_URL),
                scenario,
            )
            .download(),
        );
        assert!(matches!(bad, Some(Err(_))));
        assert_eq!(active_leases(), 0);
    }

    if run_cancel {
        let max_polls = scenario.cancel_after_polls.clamp(1, 3);
        let mut out = CALLER_PREFIX.to_vec();
        let completed = if scenario.use_custom_provider {
            poll_and_cancel_cooperative(
                configure_chunk_download(
                    ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                    scenario,
                )
                .download_into(&mut out),
                max_polls,
            )
        } else {
            poll_and_cancel_cooperative(
                configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                    .download_into(&mut out),
                max_polls,
            )
        };
        if !completed {
            assert_eq!(out.as_slice(), CALLER_PREFIX);
        }
        assert_eq!(active_leases(), 0);
        return;
    }

    match entry {
        0 => {
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download(),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download(),
                )
            };
            assert_eq!(active_leases(), 0);
            if let Some(Ok(dl_res)) = res {
                assert_eq!(dl_res.total_size, dl_res.data.len() as u64);
                assert!(scenario.max_bytes.is_none_or(|l| dl_res.total_size <= l));
                verify_driver_result_bytes(scenario, &dl_res.data);
            }
        }
        1 => {
            let mut out = CALLER_PREFIX.to_vec();
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download_into(&mut out),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download_into(&mut out),
                )
            };
            assert_eq!(active_leases(), 0);
            match res {
                Some(Ok(written)) => {
                    assert_eq!(&out[..CALLER_PREFIX.len()], CALLER_PREFIX);
                    let appended = &out[CALLER_PREFIX.len()..];
                    assert_eq!(written, appended.len() as u64);
                    assert!(scenario.max_bytes.is_none_or(|l| written <= l));
                    verify_driver_result_bytes(scenario, appended);
                }
                Some(Err(_)) => {
                    assert_eq!(out.as_slice(), CALLER_PREFIX);
                }
                None => {}
            }
        }
        2 => {
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download_chunks(),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download_chunks(),
                )
            };
            assert_eq!(active_leases(), 0);
            if let Some(Ok(chunks_res)) = res {
                let flat = verify_chunks_contiguous(&chunks_res);
                assert!(
                    scenario
                        .max_bytes
                        .is_none_or(|l| chunks_res.total_size <= l)
                );
                verify_driver_result_bytes(scenario, &flat);
            }
        }
        _ => {
            let (sink, sink_state) = make_sink();
            let res = if scenario.use_custom_provider {
                block_on_driver_cooperative(
                    configure_chunk_download(
                        ChunkDownload::from_provider(make_provider(false), DRIVER_URL),
                        scenario,
                    )
                    .download_to_sink(sink),
                )
            } else {
                block_on_driver_cooperative(
                    configure_chunk_download(engine.chunk_download(DRIVER_URL), scenario)
                        .download_to_sink(sink),
                )
            };
            assert_eq!(active_leases(), 0);
            if let Some(Ok(written)) = res {
                assert!(scenario.max_bytes.is_none_or(|l| written <= l));
                let buf = sink_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .buf
                    .clone();
                assert_eq!(buf.len() as u64, written);
                verify_driver_result_bytes(scenario, &buf);
            }
        }
    }

    let guard = server.lock().unwrap_or_else(|e| e.into_inner());
    for req in &guard.recorded {
        verify_request_invariants(req);
    }
}

pub(crate) fn run_driver_download_scenario(mode: FuzzDriverMode, scenario: FuzzDriverScenario) {
    verify_leased_body_lifecycle();

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), 80);
    let server = Arc::new(Mutex::new(DriverServerState {
        scenario: scenario.clone(),
        get_count: 0,
        failed_once: false,
        recorded: Vec::new(),
    }));
    let expected_retry = scenario.use_default_engine_retry.then_some(1);

    let make_sink = || {
        let sink = FuzzInMemorySink::new(false, None);
        let state = Arc::clone(&sink.state);
        (sink, state)
    };

    match mode {
        FuzzDriverMode::Send => {
            let connector = SendRangeStubConnector {
                server: Arc::clone(&server),
                read_chunk_cap: scenario.read_chunk_cap.clamp(1, 64),
                yield_once: scenario.yield_pending_once,
            };
            let mut builder = HttpEngineBuilder::<
                FuzzSendRuntime,
                SendRangeStubConnector,
                NoopObserver,
                SendMode,
            >::new(connector)
            .resolve("chunk-fuzz.test", addr)
            .tcp_keepalive(Duration::from_secs(30));
            if scenario.engine_no_decompression {
                builder = builder.no_decompression();
            }
            if scenario.use_default_engine_retry {
                builder = builder.retry(
                    RetryConfig::default()
                        .max_retries(1)
                        .initial_backoff(Duration::from_millis(1))
                        .max_backoff(Duration::from_millis(2)),
                );
            }
            let Ok(engine) = builder.build() else {
                return;
            };
            let active = Arc::new(AtomicUsize::new(0));
            verify_driver_mode(
                &scenario,
                &server,
                &engine,
                |fail_checkout| SendCountingProvider {
                    engine: engine.clone(),
                    active: Arc::clone(&active),
                    fail_checkout,
                },
                || active.load(Ordering::Acquire),
                make_sink,
                expected_retry,
            );
            assert_eq!(active.load(Ordering::Acquire), 0);
        }
        FuzzDriverMode::Local => {
            let connector = LocalRangeStubConnector {
                server: Arc::clone(&server),
                read_chunk_cap: scenario.read_chunk_cap.clamp(1, 64),
                yield_once: scenario.yield_pending_once,
                _not_send: Rc::new(()),
            };
            let mut builder = HttpEngineBuilder::<
                FuzzLocalRuntime,
                LocalRangeStubConnector,
                NoopObserver,
                LocalMode,
            >::new(connector)
            .resolve("chunk-fuzz.test", addr)
            .tcp_keepalive(Duration::from_secs(30));
            if scenario.engine_no_decompression {
                builder = builder.no_decompression();
            }
            if scenario.use_default_engine_retry {
                builder = builder.retry(
                    RetryConfig::default()
                        .max_retries(1)
                        .initial_backoff(Duration::from_millis(1))
                        .max_backoff(Duration::from_millis(2)),
                );
            }
            let Ok(engine) = builder.build() else {
                return;
            };
            let active = Rc::new(Cell::new(0usize));
            verify_driver_mode(
                &scenario,
                &server,
                &engine,
                |fail_checkout| LocalCountingProvider {
                    engine: engine.clone(),
                    active: Rc::clone(&active),
                    fail_checkout,
                },
                || active.get(),
                make_sink,
                expected_retry,
            );
            assert_eq!(active.get(), 0);

            // Also verify LocalDriverSink is usable without Send/Sync.
            let local_sink = LocalDriverSink(Rc::new(RefCell::new(Vec::new())));
            assert!(local_sink.prepare(Some(0)).is_ok());
            assert!(local_sink.write_at(0, Bytes::from_static(b"ok")).is_ok());
        }
    }
}
