//! Persistent and multiplexed DNS-over-HTTPS (RFC 8484 §5.2) connection
//! drivers for HTTP/2 multiplexing and HTTP/1.1 keep-alive.
//!
//! - **HTTP/2 (built-in runtimes)**: one runtime-spawned connection driver per
//!   upstream server key multiplexes concurrent `AAAA` + `A` queries, CNAME
//!   hops, and follow-up lookups over a single TLS + HTTP/2 connection while
//!   immediately retiring on `GOAWAY`, idle timeout (`T::sleep_until`), or
//!   resolver shutdown (`ShutdownSignal`), and isolating single-stream
//!   `RST_STREAM` failures from healthy sibling streams.
//! - **HTTP/1.1 (all runtimes)**: zero-background-task keep-alive connection
//!   reuse across CNAME hops and sequential lookups, automatically discarding
//!   connections that received `Connection: close` or closed mid-exchange.
//! - **Inline HTTP/2 (custom `RuntimeCompletion` runtimes without `spawn`)**:
//!   zero-background-task idle reuse with deterministic `Drop` cleanup of
//!   self-referential `InlineH2Executor` tasks.

#![forbid(unsafe_code)]

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use std::task::Waker;
use std::time::{Duration, Instant};

use bytes::Bytes;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use http_body::Body as _;
use http_body_util::Full;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use parking_lot::Mutex;

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use super::H2ConnAction;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use super::sync::{ShutdownSignal, ShutdownSubscription, next_pool_id};
use super::{ConnReuse, RetryDisposition};
use crate::dns::DnsError;
use crate::dns::config::ValidatedDohEndpoint;
use crate::dns::doh_response::DohExchangeReply;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use crate::dns::doh_response::{
    append_bounded_dns_chunk, finalize_doh_reply, validate_doh_response_head,
};
use crate::dns::driver::doh::{
    ConnDriveState, DOH_HTTP1_MAX_BUF_BYTES, DOH_HTTP1_MAX_HEADER_BYTES,
    DOH_HTTP2_MAX_SEND_BUF_BYTES, DOH_HTTP2_WINDOW_BYTES, build_doh_request,
    collect_doh_response_body, drive_connection_step, map_hyper_error,
};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use crate::dns::driver::doh::{
    MAX_CONSECUTIVE_DOH_BODY_FRAMES, find_h2_error_source, find_io_error_source,
};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use crate::dns::driver::engine::SleepUntil;
use crate::dns::driver::tls::DohHttpVersion;
use crate::dns::driver::transport::{DnsTransport, InlineH2Executor};

/// Multiplexed HTTP/2 connection flow-control window (1 MiB) so up to 16
/// concurrent full-size DNS replies never stall on connection-level credit
/// while keeping buffered memory strictly bounded.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
const DOH_HTTP2_POOL_CONN_WINDOW_BYTES: u32 = 1024 * 1024;

/// Pool lookup key for DNS-over-HTTPS connections.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct DohServerKey {
    pub(super) addr: SocketAddr,
    pub(super) tls_server_name: Arc<str>,
    pub(super) authority: Arc<str>,
}

impl DohServerKey {
    pub(super) fn from_endpoint(addr: SocketAddr, endpoint: &ValidatedDohEndpoint) -> Self {
        Self {
            addr,
            tls_server_name: Arc::from(endpoint.tls_server_name.as_str()),
            authority: Arc::from(endpoint.authority.as_str()),
        }
    }
}

/// Outcome returned by a pooled DoH exchange attempt, pairing a transport
/// failure with its retry disposition and HTTP/2 connection eviction action.
#[derive(Debug)]
pub(super) enum DohSendOutcome<T> {
    Reply(T),
    Failed {
        error: DnsError,
        retry: RetryDisposition,
        #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
        h2_conn: H2ConnAction,
    },
}

impl<T> DohSendOutcome<T> {
    fn failed(error: DnsError, retry: RetryDisposition) -> Self {
        Self::Failed {
            error,
            retry,
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
            h2_conn: H2ConnAction::Keep,
        }
    }

    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    fn failed_h2(error: DnsError, retry: RetryDisposition, h2_conn: H2ConnAction) -> Self {
        Self::Failed {
            error,
            retry,
            h2_conn,
        }
    }
}

// ── Spawned HTTP/2 multiplexed driver (Tokio / Smol / Compio) ────────────────

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
struct H2ActivityState {
    active_streams: usize,
    last_activity: Instant,
    driver_waker: Option<Waker>,
}

/// `Clone + Send` handle referencing one live multiplexed HTTP/2 DoH
/// connection managed by a spawned background driver on its owning runtime.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
#[derive(Clone)]
pub(super) struct PooledH2Handle {
    id: u64,
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    activity: Arc<Mutex<H2ActivityState>>,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl PooledH2Handle {
    pub(super) fn id(&self) -> u64 {
        self.id
    }

    /// Returns `true` while the HTTP/2 connection still accepts new streams
    /// (becomes `false` immediately upon peer `GOAWAY` or transport close).
    pub(super) fn is_usable(&self) -> bool {
        !self.sender.is_closed()
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
struct ActiveStreamGuard<T: DnsTransport> {
    activity: Arc<Mutex<H2ActivityState>>,
    _transport: std::marker::PhantomData<fn() -> T>,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<T: DnsTransport> ActiveStreamGuard<T> {
    fn enter(activity: &Arc<Mutex<H2ActivityState>>) -> Self {
        let waker = {
            let mut st = activity.lock();
            st.active_streams = st.active_streams.saturating_add(1);
            st.last_activity = T::now();
            st.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Self {
            activity: Arc::clone(activity),
            _transport: std::marker::PhantomData,
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<T: DnsTransport> Drop for ActiveStreamGuard<T> {
    fn drop(&mut self) {
        let waker = {
            let mut st = self.activity.lock();
            st.active_streams = st.active_streams.saturating_sub(1);
            st.last_activity = T::now();
            st.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
struct EvictOnDrop<F: FnOnce(u64)> {
    id: u64,
    on_evict: Option<F>,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<F: FnOnce(u64)> EvictOnDrop<F> {
    fn evict_now(&mut self) {
        if let Some(evict) = self.on_evict.take() {
            evict(self.id);
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<F: FnOnce(u64)> Drop for EvictOnDrop<F> {
    fn drop(&mut self) {
        self.evict_now();
    }
}

/// Complete an HTTP/2 handshake over `tls_stream` using runtime executor `exec`
/// and return a shareable [`PooledH2Handle`] paired with its background driver
/// future (which the caller spawns on the matching runtime).
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) async fn handshake_pooled_h2<S, E, T, Evict>(
    tls_stream: S,
    exec: E,
    idle_timeout: Duration,
    shutdown: Arc<ShutdownSignal>,
    on_evict: Evict,
) -> Result<(PooledH2Handle, impl Future<Output = ()> + 'static), DnsError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: hyper::rt::bounds::Http2ClientConnExec<Full<Bytes>, S> + Clone + Unpin + 'static,
    T: DnsTransport,
    Evict: FnOnce(u64) + 'static,
{
    //= references/rfc/rfc8484.txt#section-5.2
    //# HTTP/2 [RFC7540] is the minimum RECOMMENDED version of HTTP for use
    //# with DoH.
    let (sender, conn) = hyper::client::conn::http2::Builder::new(exec)
        .initial_stream_window_size(DOH_HTTP2_WINDOW_BYTES)
        .initial_connection_window_size(DOH_HTTP2_POOL_CONN_WINDOW_BYTES)
        .max_send_buf_size(DOH_HTTP2_MAX_SEND_BUF_BYTES)
        .handshake::<_, Full<Bytes>>(tls_stream)
        .await
        .map_err(map_hyper_error)?;

    let id = next_pool_id();
    let activity = Arc::new(Mutex::new(H2ActivityState {
        active_streams: 0,
        last_activity: T::now(),
        driver_waker: None,
    }));
    let sender_probe = sender.clone();
    let handle = PooledH2Handle {
        id,
        sender,
        activity: Arc::clone(&activity),
    };

    let driver = run_h2_driver::<S, E, T, Evict>(
        conn,
        sender_probe,
        activity,
        id,
        idle_timeout,
        shutdown,
        on_evict,
    );
    Ok((handle, driver))
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn run_h2_driver<S, E, T, Evict>(
    conn: hyper::client::conn::http2::Connection<S, Full<Bytes>, E>,
    sender_probe: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    activity: Arc<Mutex<H2ActivityState>>,
    id: u64,
    idle_timeout: Duration,
    shutdown: Arc<ShutdownSignal>,
    on_evict: Evict,
) -> impl Future<Output = ()>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: hyper::rt::bounds::Http2ClientConnExec<Full<Bytes>, S> + Unpin + 'static,
    T: DnsTransport,
    Evict: FnOnce(u64) + 'static,
{
    // Construct the eviction guard and shutdown subscription outside the
    // `async move` block so they live in State 0 of the returned future and
    // run `on_evict(id)` even if the spawned future is dropped before its
    // first poll.
    let mut evict_guard = EvictOnDrop {
        id,
        on_evict: Some(on_evict),
    };
    let shutdown_sub = ShutdownSubscription::new(shutdown);

    async move {
        let mut conn = std::pin::pin!(conn);
        let mut sender_probe = Some(sender_probe);
        let mut idle_sleep: Option<(Instant, Pin<Box<SleepUntil<T>>>)> = None;
        let mut evicted_for_idle = false;

        poll_fn(|cx| {
            if shutdown_sub.poll_triggered(cx) {
                sender_probe = None;
                evict_guard.evict_now();
                return Poll::Ready(());
            }

            if conn.as_mut().poll(cx).is_ready() {
                sender_probe = None;
                evict_guard.evict_now();
                return Poll::Ready(());
            }

            // If idle eviction already retired this connection from the pool
            // while a concurrent caller raced into an active stream, keep
            // driving `conn` until all active streams finish and then exit.
            if evicted_for_idle {
                let active_streams = {
                    let mut st = activity.lock();
                    st.driver_waker = Some(cx.waker().clone());
                    st.active_streams
                };
                if active_streams == 0 {
                    sender_probe = None;
                    return Poll::Ready(());
                }
                return Poll::Pending;
            }

            // RFC 9113 §6.8: if the server sent GOAWAY while accepted streams are
            // still draining, retire this connection from the pool immediately so
            // no new queries are assigned to it, while continuing to poll `conn`
            // until already-accepted streams complete.
            if sender_probe.as_ref().is_none_or(|probe| probe.is_closed()) {
                sender_probe = None;
                evict_guard.evict_now();
                // Do not keep an idle timer armed once draining; `conn` completes
                // as soon as the final accepted stream finishes.
                idle_sleep = None;
                return Poll::Pending;
            }

            let (active_streams, last_activity) = {
                let mut st = activity.lock();
                st.driver_waker = Some(cx.waker().clone());
                (st.active_streams, st.last_activity)
            };

            if active_streams == 0 {
                if let Some(target_deadline) = last_activity.checked_add(idle_timeout) {
                    let needs_reset = idle_sleep
                        .as_ref()
                        .is_none_or(|(deadline, _)| *deadline != target_deadline);
                    if needs_reset {
                        idle_sleep = Some((
                            target_deadline,
                            Box::pin(SleepUntil::<T>::new(target_deadline)),
                        ));
                    }
                    if let Some((_, sleep)) = idle_sleep.as_mut()
                        && sleep.as_mut().poll(cx).is_ready()
                    {
                        // Evict from the pool before tearing down so no further
                        // callers can check out this handle, then re-check
                        // `active_streams` in case a concurrent caller raced in
                        // between releasing `activity` and eviction.
                        evict_guard.evict_now();
                        let raced_active = {
                            let mut st = activity.lock();
                            st.driver_waker = Some(cx.waker().clone());
                            st.active_streams
                        };
                        if raced_active == 0 {
                            sender_probe = None;
                            return Poll::Ready(());
                        }
                        evicted_for_idle = true;
                        idle_sleep = None;
                    }
                } else {
                    idle_sleep = None;
                }
            } else {
                idle_sleep = None;
            }

            Poll::Pending
        })
        .await;
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum H2ConnState {
    Open,
    Closed,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DohRequestPhase {
    BeforeHeaders,
    AfterHeaders,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct H2ErrorDisposition {
    pub(super) retry: RetryDisposition,
    pub(super) conn: H2ConnAction,
}

/// Classify whether a `hyper::Error` from a pooled HTTP/2 DoH request should
/// evict the shared H2 connection and/or allow a transparent one-shot retry.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) fn classify_h2_error(
    err: &hyper::Error,
    conn_state: H2ConnState,
    reuse: ConnReuse,
    phase: DohRequestPhase,
) -> H2ErrorDisposition {
    let conn_action = match conn_state {
        H2ConnState::Closed => H2ConnAction::Evict,
        H2ConnState::Open => H2ConnAction::Keep,
    };
    let retry_before_headers = match phase {
        DohRequestPhase::BeforeHeaders => RetryDisposition::Retryable,
        DohRequestPhase::AfterHeaders => RetryDisposition::Terminal,
    };

    if let Some(h2_err) = find_h2_error_source(err) {
        if h2_err.is_go_away() {
            // RFC 9113 §6.8: only remote peer GOAWAY guarantees unprocessed
            // streams; library-initiated GOAWAY indicates a peer HTTP/2
            // protocol violation and must never be retried.
            return H2ErrorDisposition {
                retry: if h2_err.is_remote() {
                    retry_before_headers
                } else {
                    RetryDisposition::Terminal
                },
                conn: H2ConnAction::Evict,
            };
        }
        if h2_err.is_reset() {
            // RFC 9113 §8.7: only remote REFUSED_STREAM guarantees zero server
            // processing; other single-stream resets stay Terminal while
            // keeping the parent multiplexed connection healthy.
            let retry = if h2_err.is_remote() && h2_err.reason() == Some(h2::Reason::REFUSED_STREAM)
            {
                retry_before_headers
            } else {
                RetryDisposition::Terminal
            };
            return H2ErrorDisposition {
                retry,
                conn: conn_action,
            };
        }
        if h2_err.reason().is_some() {
            // Bare `h2::Error::from(reason)` (`Kind::Reason`) arises on fatal
            // H2 client readiness errors; evict the connection and only retry
            // non-library REFUSED_STREAM before headers.
            let retry =
                if !h2_err.is_library() && h2_err.reason() == Some(h2::Reason::REFUSED_STREAM) {
                    retry_before_headers
                } else {
                    RetryDisposition::Terminal
                };
            return H2ErrorDisposition {
                retry,
                conn: H2ConnAction::Evict,
            };
        }
    }

    let io_source = find_io_error_source(err);
    let is_non_parse_transport = !err.is_parse() && !err.is_user();
    let is_close_or_transport = match io_source {
        Some(io_err) => {
            crate::dns::driver::tls::classify_rustls_in_io(io_err).is_none()
                && super::is_retryable_reused_io_kind(io_err.kind())
        }
        None => {
            err.is_closed()
                || err.is_canceled()
                || err.is_incomplete_message()
                || err.is_shutdown()
                || is_non_parse_transport
        }
    };
    let conn = if conn_state == H2ConnState::Closed
        || err.is_closed()
        || err.is_shutdown()
        || err.is_canceled()
        || err.is_incomplete_message()
        || io_source.is_some()
        || is_non_parse_transport
    {
        H2ConnAction::Evict
    } else {
        H2ConnAction::Keep
    };
    let retry = if phase == DohRequestPhase::BeforeHeaders
        && conn == H2ConnAction::Evict
        && is_close_or_transport
        && reuse == ConnReuse::Reused
    {
        RetryDisposition::Retryable
    } else {
        RetryDisposition::Terminal
    };
    H2ErrorDisposition { retry, conn }
}

/// Execute one RFC 8484 DoH POST exchange on a live spawned HTTP/2 connection.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) async fn send_doh_h2_request<T: DnsTransport>(
    handle: &PooledH2Handle,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    reuse: ConnReuse,
) -> DohSendOutcome<DohExchangeReply> {
    let request = match build_doh_request(endpoint, DohHttpVersion::Http2, packet) {
        Ok(request) => request,
        Err(error) => {
            return DohSendOutcome::failed_h2(
                error,
                RetryDisposition::Terminal,
                H2ConnAction::Keep,
            );
        }
    };

    let _active = ActiveStreamGuard::<T>::enter(&handle.activity);
    let mut sender = handle.sender.clone();

    if let Err(err) = sender.ready().await {
        let disposition = classify_h2_error(
            &err,
            H2ConnState::Closed,
            reuse,
            DohRequestPhase::BeforeHeaders,
        );
        return DohSendOutcome::failed_h2(
            map_hyper_error(err),
            disposition.retry,
            H2ConnAction::Evict,
        );
    }

    let response = match sender.send_request(request).await {
        Ok(resp) => resp,
        Err(err) => {
            let conn_state = if sender.is_closed() {
                H2ConnState::Closed
            } else {
                H2ConnState::Open
            };
            let disposition =
                classify_h2_error(&err, conn_state, reuse, DohRequestPhase::BeforeHeaders);
            return DohSendOutcome::failed_h2(
                map_hyper_error(err),
                disposition.retry,
                disposition.conn,
            );
        }
    };

    let (parts, mut body) = response.into_parts();
    let age_secs = match validate_doh_response_head(parts.status, &parts.headers) {
        Ok(age_secs) => age_secs,
        Err(error) => {
            return DohSendOutcome::failed_h2(
                error,
                RetryDisposition::Terminal,
                H2ConnAction::Keep,
            );
        }
    };

    let mut wire = Vec::new();
    let mut frames_since_yield = 0usize;
    loop {
        let next_frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        let Some(frame_res) = next_frame else {
            break;
        };
        let frame = match frame_res {
            Ok(frame) => frame,
            Err(err) => {
                let conn_state = if sender.is_closed() {
                    H2ConnState::Closed
                } else {
                    H2ConnState::Open
                };
                // Response headers (`200 OK`) were already received, so the
                // server processed the request; classify solely for eviction.
                let disposition =
                    classify_h2_error(&err, conn_state, reuse, DohRequestPhase::AfterHeaders);
                return DohSendOutcome::failed_h2(
                    map_hyper_error(err),
                    disposition.retry,
                    disposition.conn,
                );
            }
        };
        if let Ok(chunk) = frame.into_data()
            && let Err(error) = append_bounded_dns_chunk(&mut wire, &chunk)
        {
            return DohSendOutcome::failed_h2(
                error,
                RetryDisposition::Terminal,
                H2ConnAction::Keep,
            );
        }
        frames_since_yield += 1;
        if frames_since_yield >= MAX_CONSECUTIVE_DOH_BODY_FRAMES {
            frames_since_yield = 0;
            crate::runtime::executor::yield_once().await;
        }
    }

    match finalize_doh_reply(wire, age_secs) {
        Ok(reply) => DohSendOutcome::Reply(reply),
        Err(error) => {
            DohSendOutcome::failed_h2(error, RetryDisposition::Terminal, H2ConnAction::Keep)
        }
    }
}

// ── Reusable HTTP/1.1 keep-alive connection (all runtimes, zero bg tasks) ────

/// Idle HTTP/1.1 DoH connection kept alive between sequential queries without
/// spawning any background task.
pub(super) struct IdleH1Conn<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    conn: Pin<Box<hyper::client::conn::http1::Connection<S, Full<Bytes>>>>,
    last_used: Instant,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<S> IdleH1Conn<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    pub(super) fn is_expired(&self, now: Instant, idle_timeout: Duration) -> bool {
        now.saturating_duration_since(self.last_used) >= idle_timeout
    }
}

/// Complete an HTTP/1.1 handshake over `tls_stream` for DoH keep-alive reuse.
pub(super) async fn handshake_h1_conn<S>(
    tls_stream: S,
    now: Instant,
) -> Result<IdleH1Conn<S>, DnsError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_header_size(DOH_HTTP1_MAX_HEADER_BYTES)
        .max_buf_size(DOH_HTTP1_MAX_BUF_BYTES)
        .handshake::<_, Full<Bytes>>(tls_stream)
        .await
        .map_err(map_hyper_error)?;
    Ok(IdleH1Conn {
        sender,
        conn: Box::pin(conn),
        last_used: now,
    })
}

/// Execute one RFC 8484 DoH POST exchange on an HTTP/1.1 connection, returning
/// the connection for keep-alive pooling if it remains healthy and ready after
/// the complete response body has been consumed.
pub(super) async fn execute_doh_h1_reusable<S, T>(
    mut h1: IdleH1Conn<S>,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    reuse: ConnReuse,
) -> DohSendOutcome<(DohExchangeReply, Option<IdleH1Conn<S>>)>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
{
    let request = match build_doh_request(endpoint, DohHttpVersion::Http1, packet) {
        Ok(request) => request,
        Err(error) => return DohSendOutcome::failed(error, RetryDisposition::Terminal),
    };

    let mut conn_state = ConnDriveState::default();

    // Probe a reused idle HTTP/1.1 connection once before queuing a new
    // request. If the server sent a clean idle FIN/close_notify, hyper's
    // `poll_read_keep_alive` observes EOF and flips `sender.is_ready()` to
    // `false` (or completes `conn`) immediately — catching stale sockets
    // without stranding `send_request` on a half-closed dispatcher.
    if reuse == ConnReuse::Reused {
        let probe_err = poll_fn(|cx| match h1.conn.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => {
                conn_state.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Err(err)) => {
                conn_state.done = true;
                Poll::Ready(Some(map_hyper_error(err)))
            }
            Poll::Pending => Poll::Ready(None),
        })
        .await;
        if conn_state.done || !h1.sender.is_ready() {
            let retry = if probe_err
                .as_ref()
                .is_none_or(|err| is_retryable_doh_error(err, reuse))
            {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            };
            return DohSendOutcome::failed(probe_err.unwrap_or(DnsError::UnexpectedEof), retry);
        }
    }

    let response = match drive_connection_step(
        h1.conn.as_mut(),
        &mut conn_state,
        |_cx| false,
        || true,
        map_hyper_error,
        async {
            h1.sender.ready().await.map_err(map_hyper_error)?;
            h1.sender
                .send_request(request)
                .await
                .map_err(map_hyper_error)
        },
    )
    .await
    {
        Ok(response) => response,
        Err(error) => {
            let retry = if is_retryable_doh_error(&error, reuse) {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            };
            return DohSendOutcome::failed(error, retry);
        }
    };

    let reply = match collect_doh_response_body(
        h1.conn.as_mut(),
        &mut conn_state,
        |_cx| false,
        || true,
        response,
    )
    .await
    {
        Ok(reply) => reply,
        Err(error) => return DohSendOutcome::failed(error, RetryDisposition::Terminal),
    };

    // Advance the H1 connection inline so hyper flips `sender.is_ready()` back
    // to `true` (or completes immediately when the server sent
    // `Connection: close`).
    if !conn_state.done && !h1.sender.is_ready() {
        poll_fn(|cx| {
            if h1.conn.as_mut().poll(cx).is_ready() {
                conn_state.done = true;
            }
            Poll::Ready(())
        })
        .await;
    }

    let keep = if !conn_state.done && h1.sender.is_ready() {
        h1.last_used = T::now();
        Some(h1)
    } else {
        None
    };

    DohSendOutcome::Reply((reply, keep))
}

// ── Inline keep-alive HTTP/2 connection (custom RuntimeCompletion runtimes) ──

/// Idle inline-driven HTTP/2 DoH connection for custom `RuntimeCompletion`
/// runtimes (`AsyncIoTransport<R>`) that do not provide a task spawner.
///
/// Clears its [`InlineH2Executor`] on drop so self-referential hyper tasks
/// holding the TLS stream are released immediately on eviction or shutdown.
pub(super) struct IdleInlineH2Conn<S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    conn: Pin<Box<hyper::client::conn::http2::Connection<S, Full<Bytes>, E>>>,
    exec: E,
    last_used: Instant,
}

impl<S, E> IdleInlineH2Conn<S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    pub(super) fn is_usable(&self, now: Instant, idle_timeout: Duration) -> bool {
        !self.sender.is_closed() && now.saturating_duration_since(self.last_used) < idle_timeout
    }
}

impl<S, E> Drop for IdleInlineH2Conn<S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    fn drop(&mut self) {
        self.exec.clear();
    }
}

/// Disarmable guard clearing an inline HTTP/2 executor if `handshake().await`
/// fails or is canceled mid-handshake, preventing self-referential task cycles.
struct ClearInlineH2ExecOnDrop<S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    exec: Option<E>,
    _stream: std::marker::PhantomData<fn() -> S>,
}

impl<S, E> ClearInlineH2ExecOnDrop<S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    fn new(exec: E) -> Self {
        Self {
            exec: Some(exec),
            _stream: std::marker::PhantomData,
        }
    }

    fn disarm(mut self) {
        self.exec = None;
    }
}

impl<S, E> Drop for ClearInlineH2ExecOnDrop<S, E>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    fn drop(&mut self) {
        if let Some(exec) = self.exec.take() {
            exec.clear();
        }
    }
}

/// Complete an inline-driven HTTP/2 handshake for `AsyncIoTransport<R>`.
pub(super) async fn handshake_inline_h2<S, E>(
    tls_stream: S,
    now: Instant,
) -> Result<IdleInlineH2Conn<S, E>, DnsError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
{
    let exec = E::new();
    let guard = ClearInlineH2ExecOnDrop::<S, E>::new(exec.clone());
    let (sender, conn) = hyper::client::conn::http2::Builder::new(exec.clone())
        .initial_stream_window_size(DOH_HTTP2_WINDOW_BYTES)
        .initial_connection_window_size(DOH_HTTP2_WINDOW_BYTES)
        .max_send_buf_size(DOH_HTTP2_MAX_SEND_BUF_BYTES)
        .handshake::<_, Full<Bytes>>(tls_stream)
        .await
        .map_err(map_hyper_error)?;
    guard.disarm();
    Ok(IdleInlineH2Conn {
        sender,
        conn: Box::pin(conn),
        exec,
        last_used: now,
    })
}

/// Execute one RFC 8484 DoH POST exchange on an inline-driven HTTP/2
/// connection, returning it for idle keep-alive reuse if healthy.
pub(super) async fn execute_doh_inline_h2_reusable<S, E, T>(
    mut h2: IdleInlineH2Conn<S, E>,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    reuse: ConnReuse,
) -> DohSendOutcome<(DohExchangeReply, Option<IdleInlineH2Conn<S, E>>)>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    E: InlineH2Executor<S>,
    T: DnsTransport,
{
    let request = match build_doh_request(endpoint, DohHttpVersion::Http2, packet) {
        Ok(request) => request,
        Err(error) => return DohSendOutcome::failed(error, RetryDisposition::Terminal),
    };

    let mut conn_state = ConnDriveState::default();

    let response = match drive_connection_step(
        h2.conn.as_mut(),
        &mut conn_state,
        |cx| h2.exec.poll_tasks(cx),
        || h2.exec.is_empty(),
        map_hyper_error,
        async {
            h2.sender.ready().await.map_err(map_hyper_error)?;
            h2.sender
                .send_request(request)
                .await
                .map_err(map_hyper_error)
        },
    )
    .await
    {
        Ok(response) => response,
        Err(error) => {
            let retry = if is_retryable_doh_error(&error, reuse) {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            };
            return DohSendOutcome::failed(error, retry);
        }
    };

    let reply = match collect_doh_response_body(
        h2.conn.as_mut(),
        &mut conn_state,
        |cx| h2.exec.poll_tasks(cx),
        || h2.exec.is_empty(),
        response,
    )
    .await
    {
        Ok(reply) => reply,
        Err(error) => return DohSendOutcome::failed(error, RetryDisposition::Terminal),
    };

    let keep = if !conn_state.done && !h2.sender.is_closed() {
        h2.last_used = T::now();
        Some(h2)
    } else {
        None
    };

    DohSendOutcome::Reply((reply, keep))
}

pub(super) fn is_retryable_doh_error(error: &DnsError, reuse: ConnReuse) -> bool {
    match error {
        // RFC 9113 §§6.8 & 8.7: remote peer GOAWAY and REFUSED_STREAM guarantee
        // the server did not process the stream, even on a freshly dialed conn.
        DnsError::Http {
            kind: crate::dns::DnsHttpKind::GoAway { .. },
            ..
        } => true,
        DnsError::Http {
            kind: crate::dns::DnsHttpKind::StreamReset { reason: Some(code) },
            ..
        } if *code == u32::from(h2::Reason::REFUSED_STREAM) => true,
        DnsError::UnexpectedEof => reuse == ConnReuse::Reused,
        DnsError::Io { kind, .. } => {
            reuse == ConnReuse::Reused && super::is_retryable_reused_io_kind(*kind)
        }
        DnsError::Http {
            kind: crate::dns::DnsHttpKind::Canceled | crate::dns::DnsHttpKind::Transport,
            ..
        } => reuse == ConnReuse::Reused,
        _ => false,
    }
}
