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
//!   zero-background-task idle reuse with deterministic `Drop` cleanup, driven
//!   inline by the single-task `h2_transport::H2Driver` with no spawned
//!   background tasks.

#![forbid(unsafe_code)]

use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use std::task::Waker;
use std::time::Duration;

use bytes::Bytes;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use http_body::Body as _;
use http_body_util::Full;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use parking_lot::Mutex;

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use super::H2ConnAction;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use super::sync::{ShutdownSignal, ShutdownSubscription, next_pool_id};
use super::{ConnReuse, RetryDisposition};
use crate::core::time::{MonoTime, Timeline};
use crate::dns::DnsError;
use crate::dns::config::ValidatedDohEndpoint;
use crate::dns::doh_response::DohExchangeReply;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use crate::dns::doh_response::{
    append_bounded_dns_chunk, finalize_doh_reply, validate_doh_response_head,
};
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use crate::dns::driver::doh_http::MAX_CONSECUTIVE_DOH_BODY_FRAMES;
use crate::dns::driver::doh_http::{
    ConnDriveState, DOH_HTTP1_MAX_BUF_BYTES, DOH_HTTP1_MAX_HEADER_BYTES, DOH_HTTP2_WINDOW_BYTES,
    DohHttpVersion, build_doh_request, collect_doh_h2_response_body, collect_doh_response_body,
    doh_h2_local_settings, drive_connection_step, drive_h2_inline_step, map_h2_aioduct_error,
    map_hyper_error,
};
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use crate::dns::driver::doh_http::{DnsTransportH2Clock, doh_h2_pool_local_settings};
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use crate::dns::driver::engine::{MonoDeadline, SleepUntilMono};
use crate::dns::driver::transport::DnsTransport;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use crate::error::Http2ErrorScope;
use crate::error::{AioductError, HttpProtocolError, PeerOrigin};
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use crate::h2_transport::H2Control;
use crate::h2_transport::{FnNowH2Clock, H2Connection, H2Driver, H2SendOutcome};

/// Multiplexed HTTP/2 connection flow-control window (1 MiB) so up to 16
/// concurrent full-size DNS replies never stall on connection-level credit
/// while keeping buffered memory strictly bounded.
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
const DOH_HTTP2_POOL_CONN_WINDOW_BYTES: u32 = 1024 * 1024;

/// Maximum grace period a draining pooled DoH HTTP/2 driver waits for in-flight
/// streams and wire close after admission closes (`GOAWAY` or handle eviction).
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
const DOH_H2_DRAIN_GRACE: Duration = Duration::from_secs(5);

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
        #[cfg(any(
            feature = "tokio",
            feature = "smol",
            feature = "compio",
            test,
            feature = "__fuzz"
        ))]
        h2_conn: H2ConnAction,
    },
}

impl<T> DohSendOutcome<T> {
    fn failed(error: DnsError, retry: RetryDisposition) -> Self {
        Self::Failed {
            error,
            retry,
            #[cfg(any(
                feature = "tokio",
                feature = "smol",
                feature = "compio",
                test,
                feature = "__fuzz"
            ))]
            h2_conn: H2ConnAction::Keep,
        }
    }

    #[cfg(any(
        feature = "tokio",
        feature = "smol",
        feature = "compio",
        test,
        feature = "__fuzz"
    ))]
    fn failed_h2(error: DnsError, retry: RetryDisposition, h2_conn: H2ConnAction) -> Self {
        Self::Failed {
            error,
            retry,
            h2_conn,
        }
    }
}

// ── Spawned HTTP/2 multiplexed driver (Tokio / Smol / Compio) ────────────────

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
struct H2ActivityState {
    active_streams: usize,
    timeline: Timeline,
    last_activity: MonoTime,
    driver_waker: Option<Waker>,
}

/// `Clone + Send` handle referencing one live multiplexed HTTP/2 DoH
/// connection managed by a spawned background driver on its owning runtime.
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
#[derive(Clone)]
pub(super) struct PooledH2Handle {
    id: u64,
    sender: H2Connection<Full<Bytes>>,
    activity: Arc<Mutex<H2ActivityState>>,
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
impl PooledH2Handle {
    pub(super) fn id(&self) -> u64 {
        self.id
    }

    /// Returns `true` while the HTTP/2 connection still accepts new streams
    /// (becomes `false` immediately upon peer `GOAWAY` or transport close).
    pub(super) fn is_usable(&self) -> bool {
        !self.sender.is_closed()
    }

    /// Atomically claim one in-flight stream slot under `max_in_flight` while
    /// holding the pool bucket lock so idle eviction cannot race ahead of
    /// request submission.
    ///
    /// Returns any stored driver [`Waker`] separately so the caller can wake
    /// the background driver *after* dropping the bucket lock / `RefCell`
    /// borrow.
    #[cfg(all(
        feature = "doh",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    ))]
    pub(super) fn try_acquire_stream<T: DnsTransport>(
        &self,
        max_in_flight: usize,
    ) -> Option<(ActiveStreamGuard<T>, Option<Waker>)> {
        if !self.is_usable() {
            return None;
        }
        let limit = max_in_flight.max(1);
        let waker = {
            let mut st = self.activity.lock();
            if st.active_streams >= limit {
                return None;
            }
            st.active_streams = st.active_streams.saturating_add(1);
            st.last_activity = st.timeline.at(T::now());
            st.driver_waker.take()
        };
        Some((
            ActiveStreamGuard {
                activity: Arc::clone(&self.activity),
                _transport: std::marker::PhantomData,
            },
            waker,
        ))
    }

    /// Claim the leader's initial in-flight stream slot before publishing the
    /// handle into the pool bucket and spawning the background driver.
    #[cfg(all(
        feature = "doh",
        any(feature = "tokio", feature = "smol", feature = "compio")
    ))]
    pub(super) fn enter_initial_stream<T: DnsTransport>(&self) -> ActiveStreamGuard<T> {
        ActiveStreamGuard::<T>::enter(&self.activity)
    }
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) struct ActiveStreamGuard<T: DnsTransport> {
    activity: Arc<Mutex<H2ActivityState>>,
    _transport: std::marker::PhantomData<fn() -> T>,
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
impl<T: DnsTransport> ActiveStreamGuard<T> {
    fn enter(activity: &Arc<Mutex<H2ActivityState>>) -> Self {
        let waker = {
            let mut st = activity.lock();
            st.active_streams = st.active_streams.saturating_add(1);
            st.last_activity = st.timeline.at(T::now());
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

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
impl<T: DnsTransport> Drop for ActiveStreamGuard<T> {
    fn drop(&mut self) {
        let waker = {
            let mut st = self.activity.lock();
            st.active_streams = st.active_streams.saturating_sub(1);
            st.last_activity = st.timeline.at(T::now());
            st.driver_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
struct EvictOnDrop<F: FnOnce(u64)> {
    id: u64,
    on_evict: Option<F>,
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
impl<F: FnOnce(u64)> EvictOnDrop<F> {
    fn evict_now(&mut self) {
        if let Some(evict) = self.on_evict.take() {
            evict(self.id);
        }
    }
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
impl<F: FnOnce(u64)> Drop for EvictOnDrop<F> {
    fn drop(&mut self) {
        self.evict_now();
    }
}

/// Complete an HTTP/2 handshake over `tls_stream` and return a shareable
/// [`PooledH2Handle`] paired with its single-task background driver future
/// (which the caller spawns on the matching runtime).
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) async fn handshake_pooled_h2<S, T, Evict>(
    tls_stream: S,
    idle_timeout: Duration,
    shutdown: Arc<ShutdownSignal>,
    on_evict: Evict,
) -> Result<(PooledH2Handle, impl Future<Output = ()> + 'static), DnsError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    Evict: FnOnce(u64) + 'static,
{
    //= references/rfc/rfc8484.txt#section-5.2
    //# HTTP/2 [RFC7540] is the minimum RECOMMENDED version of HTTP for use
    //# with DoH.
    let timeline = Timeline::new(T::now());
    let (sender, mut conn) = crate::h2_transport::handshake_with_clock_instance::<
        DnsTransportH2Clock<T>,
        S,
        Full<Bytes>,
    >(
        DnsTransportH2Clock::with_timeline(timeline),
        tls_stream,
        doh_h2_pool_local_settings(DOH_HTTP2_POOL_CONN_WINDOW_BYTES, idle_timeout),
    );
    conn.flush_initial_preface()
        .await
        .map_err(map_h2_aioduct_error)?;

    let id = next_pool_id();
    let activity = Arc::new(Mutex::new(H2ActivityState {
        active_streams: 0,
        timeline,
        last_activity: timeline.at(T::now()),
        driver_waker: None,
    }));
    // Hold only `Arc<H2Control>` (not a cloned `H2Connection`) so dropping all
    // pooled/caller handles immediately drops the last `H2KeepAlive` and
    // triggers graceful shutdown without waiting for `idle_timeout`.
    let control = Arc::clone(sender.control());
    let handle = PooledH2Handle {
        id,
        sender,
        activity: Arc::clone(&activity),
    };

    let driver = run_h2_driver::<S, T, Evict>(
        conn,
        control,
        activity,
        timeline,
        id,
        idle_timeout,
        shutdown,
        on_evict,
    );
    Ok((handle, driver))
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
#[allow(clippy::too_many_arguments)]
fn run_h2_driver<S, T, Evict>(
    conn: H2Driver<DnsTransportH2Clock<T>, S, Full<Bytes>>,
    control: Arc<H2Control>,
    activity: Arc<Mutex<H2ActivityState>>,
    timeline: Timeline,
    id: u64,
    idle_timeout: Duration,
    shutdown: Arc<ShutdownSignal>,
    on_evict: Evict,
) -> impl Future<Output = ()>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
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
        let mut conn = Some(conn);
        let mut idle_sleep: Option<(MonoTime, Pin<Box<SleepUntilMono<T>>>)> = None;
        let mut drain_sleep: Option<Pin<Box<SleepUntilMono<T>>>> = None;
        let mut evicted_for_idle = false;

        poll_fn(|cx| {
            if shutdown_sub.poll_triggered(cx) {
                conn = None;
                idle_sleep = None;
                drain_sleep = None;
                evict_guard.evict_now();
                return Poll::Ready(());
            }

            if let Some(driver) = conn.as_mut()
                && Pin::new(driver).poll(cx).is_ready()
            {
                conn = None;
                idle_sleep = None;
                drain_sleep = None;
                evict_guard.evict_now();
                return Poll::Ready(());
            }

            // RFC 9113 §6.8: if the server sent GOAWAY or all external handles
            // dropped (including after an idle-eviction race), retire this
            // connection from the pool immediately and bound remaining drain
            // time by `DOH_H2_DRAIN_GRACE` so neither a stalled peer stream nor
            // a blackholed socket can leak the background driver task.
            if !control.is_accepting() {
                evict_guard.evict_now();
                idle_sleep = None;
                let active_streams = {
                    let mut st = activity.lock();
                    st.driver_waker = Some(cx.waker().clone());
                    st.active_streams
                };
                if evicted_for_idle && active_streams == 0 {
                    conn = None;
                    drain_sleep = None;
                    return Poll::Ready(());
                }
                if drain_sleep.is_none() {
                    let deadline = timeline.at(T::now()).saturating_add(DOH_H2_DRAIN_GRACE);
                    drain_sleep =
                        Some(Box::pin(MonoDeadline::new(timeline, deadline).sleep::<T>()));
                }
                if let Some(sleep) = drain_sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    conn = None;
                    drain_sleep = None;
                    return Poll::Ready(());
                }
                return Poll::Pending;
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
                    conn = None;
                    drain_sleep = None;
                    return Poll::Ready(());
                }
                return Poll::Pending;
            }

            let (active_streams, last_activity) = {
                let mut st = activity.lock();
                st.driver_waker = Some(cx.waker().clone());
                (st.active_streams, st.last_activity)
            };

            if active_streams == 0 {
                let target_deadline = last_activity.saturating_add(idle_timeout);
                let needs_reset = idle_sleep
                    .as_ref()
                    .is_none_or(|(deadline, _)| *deadline != target_deadline);
                if needs_reset {
                    idle_sleep = Some((
                        target_deadline,
                        Box::pin(MonoDeadline::new(timeline, target_deadline).sleep::<T>()),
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
                        conn = None;
                        idle_sleep = None;
                        return Poll::Ready(());
                    }
                    evicted_for_idle = true;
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

/// Classify whether a pre-header [`AioductError`] from a pooled or inline
/// HTTP/2 DoH request allows a transparent one-shot retry.
fn classify_h2_pre_header_retry(
    err: &AioductError,
    proven_unprocessed: bool,
    reuse: ConnReuse,
) -> RetryDisposition {
    match err.unwrap_context() {
        AioductError::Tls(_) => RetryDisposition::Terminal,
        AioductError::HttpProtocol(protocol) => match protocol {
            HttpProtocolError::Http2GoAway { origin, .. } => {
                if *origin == PeerOrigin::Remote
                    && (proven_unprocessed || reuse == ConnReuse::Reused)
                {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::Http2Reset {
                origin,
                reason_code,
                ..
            } => {
                // RFC 9113 §8.7: only remote REFUSED_STREAM prior to any
                // response headers (`proven_unprocessed`) guarantees zero
                // server processing; other single-stream resets stay Terminal.
                if *origin == PeerOrigin::Remote
                    && *reason_code == HttpProtocolError::H2_REFUSED_STREAM
                    && proven_unprocessed
                {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::Http2Protocol { .. } => {
                // If a reused connection already failed on an earlier stream
                // before our request was ever opened (`proven_unprocessed`),
                // retrying on a fresh connection is safe.
                if reuse == ConnReuse::Reused && proven_unprocessed {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::HeaderTooLarge { .. }
            | HttpProtocolError::Parse { .. }
            | HttpProtocolError::Protocol { .. } => RetryDisposition::Terminal,
            HttpProtocolError::Io { kind, .. } => {
                if reuse == ConnReuse::Reused
                    && (proven_unprocessed || super::is_retryable_reused_io_kind(*kind))
                {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            HttpProtocolError::ConnectionClosed { .. }
            | HttpProtocolError::IncompleteMessage { .. }
            | HttpProtocolError::Canceled { .. }
            | HttpProtocolError::Timeout { .. } => {
                if reuse == ConnReuse::Reused {
                    RetryDisposition::Retryable
                } else {
                    RetryDisposition::Terminal
                }
            }
            _ => RetryDisposition::Terminal,
        },
        AioductError::Io(io_err) => {
            if reuse == ConnReuse::Reused
                && (proven_unprocessed || super::is_retryable_reused_io_kind(io_err.kind()))
            {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            }
        }
        _ => RetryDisposition::Terminal,
    }
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum H2ConnState {
    Open,
    Closed,
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DohRequestPhase {
    BeforeHeaders,
    AfterHeaders,
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct H2ErrorDisposition {
    pub(super) retry: RetryDisposition,
    pub(super) conn: H2ConnAction,
}

/// Classify whether an [`AioductError`] from a pooled HTTP/2 DoH request should
/// evict the shared H2 connection and/or allow a transparent one-shot retry.
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) fn classify_h2_error(
    err: &AioductError,
    proven_unprocessed: bool,
    conn_state: H2ConnState,
    reuse: ConnReuse,
    phase: DohRequestPhase,
) -> H2ErrorDisposition {
    let conn_action = match conn_state {
        H2ConnState::Closed => H2ConnAction::Evict,
        H2ConnState::Open => H2ConnAction::Keep,
    };
    let retry = match phase {
        DohRequestPhase::BeforeHeaders => {
            classify_h2_pre_header_retry(err, proven_unprocessed, reuse)
        }
        DohRequestPhase::AfterHeaders => RetryDisposition::Terminal,
    };
    let evict = match err.unwrap_context() {
        AioductError::Tls(_) | AioductError::Io(_) => true,
        AioductError::HttpProtocol(protocol) => !matches!(
            protocol,
            HttpProtocolError::Http2Reset { .. }
                | HttpProtocolError::HeaderTooLarge { .. }
                | HttpProtocolError::Http2Protocol {
                    scope: Http2ErrorScope::Stream,
                    ..
                }
        ),
        _ => false,
    };
    H2ErrorDisposition {
        retry,
        conn: if evict {
            H2ConnAction::Evict
        } else {
            conn_action
        },
    }
}

/// Extract `(error, proven_unprocessed)` from an [`H2SendOutcome`].
///
/// Both `PreSubmitRejected` and `Recovered` guarantee that zero wire stream was
/// ever opened on the connection, so they are always `proven_unprocessed = true`
/// (TLS errors are still marked `Terminal` by `classify_h2_error`).
fn unpack_h2_send_outcome<B>(outcome: H2SendOutcome<B>) -> (AioductError, bool) {
    match outcome {
        H2SendOutcome::ProvenUnprocessed(error)
        | H2SendOutcome::PreSubmitRejected { error, .. }
        | H2SendOutcome::Recovered { error, .. } => (error, true),
        H2SendOutcome::StreamRejected(error) | H2SendOutcome::Failed(error) => (error, false),
    }
}

/// Execute one RFC 8484 DoH POST exchange on a live spawned HTTP/2 connection
/// (acquiring a stream activity guard locally for direct callers/tests).
#[cfg(any(test, feature = "__fuzz"))]
pub(super) async fn send_doh_h2_request<T: DnsTransport>(
    handle: &PooledH2Handle,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    reuse: ConnReuse,
) -> DohSendOutcome<DohExchangeReply> {
    let active = ActiveStreamGuard::<T>::enter(&handle.activity);
    send_doh_h2_request_with_guard::<T>(handle, active, endpoint, packet, reuse).await
}

/// Execute one RFC 8484 DoH POST exchange on a live spawned HTTP/2 connection
/// using a stream activity guard already claimed under the pool bucket lock.
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) async fn send_doh_h2_request_with_guard<T: DnsTransport>(
    handle: &PooledH2Handle,
    _active: ActiveStreamGuard<T>,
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

    let sender = handle.sender.clone();

    let opened = match sender.try_send_request(request).await {
        Ok(opened) => opened,
        Err(outcome) => {
            let (err, proven_unprocessed) = unpack_h2_send_outcome(outcome);
            let conn_state = if sender.is_closed() {
                H2ConnState::Closed
            } else {
                H2ConnState::Open
            };
            let disposition = classify_h2_error(
                &err,
                proven_unprocessed,
                conn_state,
                reuse,
                DohRequestPhase::BeforeHeaders,
            );
            return DohSendOutcome::failed_h2(
                map_h2_aioduct_error(err),
                disposition.retry,
                disposition.conn,
            );
        }
    };

    let crate::h2_transport::H2OpenedResponse {
        response, mut body, ..
    } = opened;
    let age_secs = match validate_doh_response_head(response.status(), response.headers()) {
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
                let disposition = classify_h2_error(
                    &err,
                    false,
                    conn_state,
                    reuse,
                    DohRequestPhase::AfterHeaders,
                );
                return DohSendOutcome::failed_h2(
                    map_h2_aioduct_error(err),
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
    timeline: Timeline,
    last_used: MonoTime,
}

impl<S> IdleH1Conn<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    pub(super) fn is_expired(&self, now: MonoTime, idle_timeout: Duration) -> bool {
        now.checked_duration_since(self.last_used)
            .is_none_or(|age| age >= idle_timeout)
    }

    #[cfg(feature = "doh")]
    pub(super) fn touch(&mut self, now: MonoTime) {
        self.last_used = now;
    }
}

/// Complete an HTTP/1.1 handshake over `tls_stream` for DoH keep-alive reuse.
pub(super) async fn handshake_h1_conn<S, T>(
    tls_stream: S,
    timeline: Timeline,
) -> Result<IdleH1Conn<S>, DnsError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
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
        timeline,
        last_used: timeline.at(T::now()),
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
        h1.last_used = h1.timeline.at(T::now());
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
/// Owns our single-task [`H2Driver`] directly with zero background tasks and
/// zero self-referential executor cycles.
pub(super) struct IdleInlineH2Conn<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    sender: H2Connection<Full<Bytes>>,
    driver: H2Driver<FnNowH2Clock, S, Full<Bytes>>,
    timeline: Timeline,
    last_used: MonoTime,
}

impl<S> IdleInlineH2Conn<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    pub(super) fn is_usable(&self, now: MonoTime, idle_timeout: Duration) -> bool {
        !self.sender.is_closed()
            && now
                .checked_duration_since(self.last_used)
                .is_some_and(|age| age < idle_timeout)
    }

    #[cfg(feature = "doh")]
    pub(super) fn touch(&mut self, now: MonoTime) {
        self.last_used = now;
    }
}

/// Complete an inline-driven HTTP/2 handshake for `AsyncIoTransport<R>`.
pub(super) async fn handshake_inline_h2<S, T>(
    tls_stream: S,
    timeline: Timeline,
) -> Result<IdleInlineH2Conn<S>, DnsError>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
{
    let (sender, mut driver) =
        crate::h2_transport::handshake_with_clock_instance::<FnNowH2Clock, S, Full<Bytes>>(
            FnNowH2Clock::with_timeline(timeline, T::now),
            tls_stream,
            doh_h2_local_settings(DOH_HTTP2_WINDOW_BYTES),
        );
    driver
        .flush_initial_preface()
        .await
        .map_err(map_h2_aioduct_error)?;
    Ok(IdleInlineH2Conn {
        sender,
        driver,
        timeline,
        last_used: timeline.at(T::now()),
    })
}

/// Execute one RFC 8484 DoH POST exchange on an inline-driven HTTP/2
/// connection, returning it for idle keep-alive reuse if healthy.
pub(super) async fn execute_doh_inline_h2_reusable<S, T>(
    mut h2: IdleInlineH2Conn<S>,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    reuse: ConnReuse,
) -> DohSendOutcome<(DohExchangeReply, Option<IdleInlineH2Conn<S>>)>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
{
    let request = match build_doh_request(endpoint, DohHttpVersion::Http2, packet) {
        Ok(request) => request,
        Err(error) => return DohSendOutcome::failed(error, RetryDisposition::Terminal),
    };

    let mut conn_state = ConnDriveState::default();

    // Probe a reused idle inline HTTP/2 connection once before queuing a new
    // request so a peer GOAWAY or clean idle FIN buffered while idle is
    // detected before writing HEADERS onto a dead socket.
    if reuse == ConnReuse::Reused {
        poll_fn(|cx| {
            if Pin::new(&mut h2.driver).poll(cx).is_ready() {
                conn_state.done = true;
            }
            Poll::Ready(())
        })
        .await;
        if conn_state.done || h2.sender.is_closed() {
            let err = if let Some(terminal) = h2.sender.control().terminal_error() {
                map_h2_aioduct_error(terminal)
            } else if let Some(goaway) = h2.sender.control().remote_goaway() {
                DnsError::Http {
                    kind: crate::dns::DnsHttpKind::GoAway {
                        reason: Some(u64::from(goaway.error_code)),
                    },
                    message: "remote peer sent GOAWAY".to_owned(),
                }
            } else {
                DnsError::UnexpectedEof
            };
            let retry = if matches!(err, DnsError::Tls { .. }) {
                RetryDisposition::Terminal
            } else {
                RetryDisposition::Retryable
            };
            return DohSendOutcome::failed(err, retry);
        }
    }

    let mut send_error: Option<(AioductError, bool)> = None;
    let opened = match drive_h2_inline_step(Pin::new(&mut h2.driver), &mut conn_state, async {
        h2.sender
            .try_send_request(request)
            .await
            .map_err(|outcome| {
                let (err, unprocessed) = unpack_h2_send_outcome(outcome);
                send_error = Some((err.clone(), unprocessed));
                map_h2_aioduct_error(err)
            })
    })
    .await
    {
        Ok(opened) => opened,
        Err(error) => {
            let retry = if let Some((raw_err, proven_unprocessed)) = send_error {
                classify_h2_pre_header_retry(&raw_err, proven_unprocessed, reuse)
            } else if is_retryable_doh_error(&error, reuse) {
                RetryDisposition::Retryable
            } else {
                RetryDisposition::Terminal
            };
            return DohSendOutcome::failed(error, retry);
        }
    };

    let reply =
        match collect_doh_h2_response_body(Pin::new(&mut h2.driver), &mut conn_state, opened).await
        {
            Ok(reply) => reply,
            Err(error) => return DohSendOutcome::failed(error, RetryDisposition::Terminal),
        };

    let keep = if !conn_state.done && !h2.sender.is_closed() {
        h2.last_used = h2.timeline.at(T::now());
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
        } if *code == u64::from(HttpProtocolError::H2_REFUSED_STREAM) => true,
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

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::io;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use parking_lot::Mutex;

    use super::{
        ConnReuse, DohSendOutcome, DohServerKey, H2ConnAction, RetryDisposition,
        execute_doh_h1_reusable, execute_doh_inline_h2_reusable, handshake_h1_conn,
        handshake_inline_h2, handshake_pooled_h2, send_doh_h2_request,
    };
    use crate::core::time::Timeline;
    use crate::dns::DnsError;
    use crate::dns::config::{ValidatedDohEndpoint, parse_doh_endpoint_url};
    use crate::dns::doh_response::MAX_DOH_RESPONSE_BYTES;
    use crate::dns::driver::doh_http::DOH_HTTP1_MAX_HEADER_BYTES;
    use crate::dns::driver::pool::FramedDnsQuery;
    use crate::dns::driver::pool::sync::ShutdownSignal;
    use crate::dns::driver::transport::DnsTransport;

    const H2_CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const H2_FRAME_DATA: u8 = 0x0;
    const H2_FRAME_HEADERS: u8 = 0x1;
    const H2_FRAME_RST_STREAM: u8 = 0x3;
    const H2_FRAME_SETTINGS: u8 = 0x4;
    const H2_FRAME_PING: u8 = 0x6;
    const H2_FRAME_GOAWAY: u8 = 0x7;
    const H2_FLAG_END_STREAM: u8 = 0x1;
    const H2_FLAG_ACK: u8 = 0x1;
    const H2_FLAG_END_HEADERS: u8 = 0x4;

    const MAX_POLL_STEPS: usize = 256;

    thread_local! {
        static DOH_CLOCK: Cell<Option<Instant>> = const { Cell::new(None) };
    }

    fn fuzz_now() -> Instant {
        DOH_CLOCK.with(|cell| {
            let current = cell.get().unwrap_or_else(Instant::now);
            cell.set(Some(current));
            current
        })
    }

    fn reset_clock() {
        DOH_CLOCK.with(|cell| cell.set(Some(Instant::now())));
    }

    fn advance_clock(delta: Duration) {
        DOH_CLOCK.with(|cell| {
            let base = cell.get().unwrap_or_else(Instant::now);
            if let Some(next) = base.checked_add(delta) {
                cell.set(Some(next));
            }
        });
    }

    struct FuzzSleep(Instant);

    impl Future for FuzzSleep {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            if fuzz_now() >= self.0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    struct PipeSide {
        buf: VecDeque<u8>,
        closed: bool,
        read_error: Option<io::ErrorKind>,
        write_error: Option<io::ErrorKind>,
        read_interrupted_once: bool,
        write_interrupted_once: bool,
        write_pending_once: bool,
        max_read_chunk: usize,
        max_write_chunk: usize,
    }

    impl PipeSide {
        fn new(max_read_chunk: usize, max_write_chunk: usize) -> Self {
            Self {
                buf: VecDeque::new(),
                closed: false,
                read_error: None,
                write_error: None,
                read_interrupted_once: false,
                write_interrupted_once: false,
                write_pending_once: false,
                max_read_chunk: max_read_chunk.max(1),
                max_write_chunk: max_write_chunk.max(1),
            }
        }
    }

    struct DuplexInner {
        c2s: Mutex<PipeSide>,
        s2c: Mutex<PipeSide>,
        live_handles: Arc<AtomicUsize>,
    }

    struct FuzzDuplex {
        inner: Arc<DuplexInner>,
    }

    impl Clone for FuzzDuplex {
        fn clone(&self) -> Self {
            self.inner.live_handles.fetch_add(1, Ordering::Relaxed);
            Self {
                inner: Arc::clone(&self.inner),
            }
        }
    }

    impl Drop for FuzzDuplex {
        fn drop(&mut self) {
            self.inner.live_handles.fetch_sub(1, Ordering::Relaxed);
        }
    }

    impl FuzzDuplex {
        fn new(max_read_chunk: usize, max_write_chunk: usize) -> (Self, Arc<AtomicUsize>) {
            let live = Arc::new(AtomicUsize::new(1));
            let duplex = Self {
                inner: Arc::new(DuplexInner {
                    c2s: Mutex::new(PipeSide::new(usize::MAX, max_write_chunk)),
                    s2c: Mutex::new(PipeSide::new(max_read_chunk, usize::MAX)),
                    live_handles: Arc::clone(&live),
                }),
            };
            (duplex, live)
        }

        fn push_server_bytes(&self, bytes: &[u8]) {
            self.inner.s2c.lock().buf.extend(bytes);
        }

        fn close_server(&self) {
            self.inner.s2c.lock().closed = true;
        }

        fn drain_client_bytes(&self) -> Vec<u8> {
            self.inner.c2s.lock().buf.drain(..).collect()
        }
    }

    impl hyper::rt::Read for FuzzDuplex {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            let mut pipe = self.inner.s2c.lock();
            if pipe.read_interrupted_once {
                pipe.read_interrupted_once = false;
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")));
            }
            if let Some(kind) = pipe.read_error.take() {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz read err")));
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
            Poll::Pending
        }
    }

    impl hyper::rt::Write for FuzzDuplex {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut pipe = self.inner.c2s.lock();
            if pipe.write_pending_once {
                pipe.write_pending_once = false;
                return Poll::Pending;
            }
            if pipe.write_interrupted_once {
                pipe.write_interrupted_once = false;
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")));
            }
            if let Some(kind) = pipe.write_error {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz write err")));
            }
            if pipe.closed {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")));
            }
            let n = buf.len().min(pipe.max_write_chunk);
            pipe.buf.extend(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let pipe = self.inner.c2s.lock();
            if let Some(kind) = pipe.write_error {
                return Poll::Ready(Err(io::Error::new(kind, "fuzz flush err")));
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.inner.c2s.lock().closed = true;
            Poll::Ready(Ok(()))
        }
    }

    struct FuzzDnsTransport;

    impl DnsTransport for FuzzDnsTransport {
        type Sleep = FuzzSleep;
        type UdpSocket = ();
        type TcpStream = FuzzDuplex;

        fn now() -> Instant {
            fuzz_now()
        }

        fn system_time() -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            FuzzSleep(deadline)
        }

        async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "fuzz"))
        }

        async fn udp_send(
            _sock: &Self::UdpSocket,
            packet: Vec<u8>,
        ) -> (io::Result<usize>, Vec<u8>) {
            (
                Err(io::Error::new(io::ErrorKind::Unsupported, "fuzz")),
                packet,
            )
        }

        async fn udp_recv(_sock: &Self::UdpSocket, buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
            (Err(io::Error::new(io::ErrorKind::Unsupported, "fuzz")), buf)
        }

        async fn tcp_exchange(
            _server: SocketAddr,
            _query: FramedDnsQuery,
        ) -> Result<Vec<u8>, DnsError> {
            Err(DnsError::UnsupportedTransport)
        }

        async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "fuzz"))
        }
    }

    fn test_endpoint() -> Option<ValidatedDohEndpoint> {
        parse_doh_endpoint_url("https://dns.example.test/dns-query").ok()
    }

    fn sample_dns_query(txid: u16) -> Vec<u8> {
        let mut wire = vec![0u8; 12];
        wire[0..2].copy_from_slice(&txid.to_be_bytes());
        wire[2] = 0x01;
        wire
    }

    // ── Minimal deterministic HTTP/2 wire frame codec ────────────────────────

    fn h2_encode_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(9 + len);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.push(frame_type);
        out.push(flags);
        out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn h2_server_settings_frame() -> Vec<u8> {
        // MAX_CONCURRENT_STREAMS = 16 (id=3)
        let mut payload = Vec::with_capacity(6);
        payload.extend_from_slice(&3u16.to_be_bytes());
        payload.extend_from_slice(&16u32.to_be_bytes());
        h2_encode_frame(H2_FRAME_SETTINGS, 0, 0, &payload)
    }

    fn h2_settings_ack_frame() -> Vec<u8> {
        h2_encode_frame(H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, &[])
    }

    fn h2_ping_ack_frame(opaque: &[u8; 8]) -> Vec<u8> {
        h2_encode_frame(H2_FRAME_PING, H2_FLAG_ACK, 0, opaque)
    }

    fn h2_rst_stream_frame(stream_id: u32, error_code: u32) -> Vec<u8> {
        h2_encode_frame(H2_FRAME_RST_STREAM, 0, stream_id, &error_code.to_be_bytes())
    }

    fn h2_goaway_frame(last_stream_id: u32, error_code: u32) -> Vec<u8> {
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&(last_stream_id & 0x7fff_ffff).to_be_bytes());
        payload.extend_from_slice(&error_code.to_be_bytes());
        h2_encode_frame(H2_FRAME_GOAWAY, 0, 0, &payload)
    }

    fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
        // Literal header field without indexing — new name (RFC 7541 §6.2.2)
        out.push(0x00);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
    }

    fn h2_response_headers_block(
        status: u16,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
        content_length: Option<usize>,
        age: Option<u32>,
    ) -> Vec<u8> {
        let mut block = Vec::new();
        match status {
            200 => block.push(0x88), // indexed :status 200
            204 => block.push(0x89), // indexed :status 204
            404 => block.push(0x8d), // indexed :status 404
            500 => block.push(0x8e), // indexed :status 500
            code => {
                let s = code.to_string();
                hpack_encode_literal(&mut block, ":status", &s);
            }
        }
        if let Some(ct) = content_type {
            hpack_encode_literal(&mut block, "content-type", ct);
        }
        if let Some(ce) = content_encoding {
            hpack_encode_literal(&mut block, "content-encoding", ce);
        }
        if let Some(cl) = content_length {
            let s = cl.to_string();
            hpack_encode_literal(&mut block, "content-length", &s);
        }
        if let Some(a) = age {
            let s = a.to_string();
            hpack_encode_literal(&mut block, "age", &s);
        }
        block
    }

    fn h2_encode_response_frames(
        stream_id: u32,
        headers_block: &[u8],
        body: &[u8],
        chunk_size: usize,
        end_stream_on_headers: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut hflags = H2_FLAG_END_HEADERS;
        if end_stream_on_headers && body.is_empty() {
            hflags |= H2_FLAG_END_STREAM;
        }
        out.extend_from_slice(&h2_encode_frame(
            H2_FRAME_HEADERS,
            hflags,
            stream_id,
            headers_block,
        ));
        if !end_stream_on_headers {
            if body.is_empty() {
                out.extend_from_slice(&h2_encode_frame(
                    H2_FRAME_DATA,
                    H2_FLAG_END_STREAM,
                    stream_id,
                    &[],
                ));
            } else {
                let step = chunk_size.clamp(1, 16_384);
                let mut offset = 0usize;
                while offset < body.len() {
                    let end = (offset + step).min(body.len());
                    let is_last = end == body.len();
                    let flags = if is_last { H2_FLAG_END_STREAM } else { 0 };
                    out.extend_from_slice(&h2_encode_frame(
                        H2_FRAME_DATA,
                        flags,
                        stream_id,
                        &body[offset..end],
                    ));
                    offset = end;
                }
            }
        }
        out
    }

    /// Parse buffered client->server H2 bytes, automatically replying with
    /// `SETTINGS ACK` / `PING ACK` and recording any newly opened client
    /// stream IDs.
    struct MockH2Server {
        inbuf: Vec<u8>,
        preface_seen: bool,
        open_streams: VecDeque<u32>,
    }

    impl MockH2Server {
        fn new() -> Self {
            Self {
                inbuf: Vec::new(),
                preface_seen: false,
                open_streams: VecDeque::new(),
            }
        }

        fn process_incoming(&mut self, duplex: &FuzzDuplex) {
            self.inbuf.extend_from_slice(&duplex.drain_client_bytes());
            if !self.preface_seen {
                if self.inbuf.len() >= H2_CLIENT_PREFACE.len() {
                    if self.inbuf.starts_with(H2_CLIENT_PREFACE) {
                        self.inbuf.drain(..H2_CLIENT_PREFACE.len());
                        self.preface_seen = true;
                        duplex.push_server_bytes(&h2_server_settings_frame());
                    } else {
                        self.inbuf.clear();
                        return;
                    }
                } else {
                    return;
                }
            }
            while self.inbuf.len() >= 9 {
                let len = (usize::from(self.inbuf[0]) << 16)
                    | (usize::from(self.inbuf[1]) << 8)
                    | usize::from(self.inbuf[2]);
                let ftype = self.inbuf[3];
                let flags = self.inbuf[4];
                let sid = u32::from_be_bytes([
                    self.inbuf[5] & 0x7f,
                    self.inbuf[6],
                    self.inbuf[7],
                    self.inbuf[8],
                ]);
                if self.inbuf.len() < 9 + len {
                    break;
                }
                let payload = self.inbuf[9..9 + len].to_vec();
                self.inbuf.drain(..9 + len);
                match ftype {
                    H2_FRAME_SETTINGS if (flags & H2_FLAG_ACK) == 0 => {
                        duplex.push_server_bytes(&h2_settings_ack_frame());
                    }
                    H2_FRAME_PING if (flags & H2_FLAG_ACK) == 0 && payload.len() == 8 => {
                        let mut opaque = [0u8; 8];
                        opaque.copy_from_slice(&payload);
                        duplex.push_server_bytes(&h2_ping_ack_frame(&opaque));
                    }
                    H2_FRAME_HEADERS
                        if sid > 0 && sid % 2 == 1 && !self.open_streams.contains(&sid) =>
                    {
                        self.open_streams.push_back(sid);
                    }
                    _ => {}
                }
            }
        }
    }

    // ── Track B.1: HTTP/1.1 keep-alive fuzzing ───────────────────────────────

    #[derive(Clone, Debug)]
    pub enum FuzzH1ReplyKind {
        OkKeepAlive { body_len: u16, age: Option<u32> },
        OkConnectionClose { body_len: u16 },
        BadStatus { status: u16 },
        WrongContentType,
        MissingContentType,
        UnsupportedEncoding,
        OversizedHeaders,
        OversizedBody,
        EmptyBody,
        MidBodyEof,
        RawBytes(Vec<u8>),
    }

    fn encode_h1_reply(kind: &FuzzH1ReplyKind) -> Vec<u8> {
        match kind {
            FuzzH1ReplyKind::OkKeepAlive { body_len, age } => {
                let len = usize::from((*body_len).clamp(1, 256));
                let age_hdr = age
                    .map(|a| format!("Age: {a}\r\n"))
                    .unwrap_or_default();
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len}\r\nSet-Cookie: track=1\r\n{age_hdr}\r\n"
                )
                .into_bytes();
                resp.resize(resp.len() + len, 0x42);
                resp
            }
            FuzzH1ReplyKind::OkConnectionClose { body_len } => {
                let len = usize::from((*body_len).clamp(1, 128));
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                )
                .into_bytes();
                resp.resize(resp.len() + len, 0x24);
                resp
            }
            FuzzH1ReplyKind::BadStatus { status } => {
                let code = if (201..=599).contains(status) {
                    *status
                } else {
                    503
                };
                format!(
                    "HTTP/1.1 {code} Err\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n0123456789ab"
                )
                .into_bytes()
            }
            FuzzH1ReplyKind::WrongContentType => {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: 12\r\n\r\n0123456789ab".to_vec()
            }
            FuzzH1ReplyKind::MissingContentType => {
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n0123456789ab".to_vec()
            }
            FuzzH1ReplyKind::UnsupportedEncoding => {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Encoding: gzip\r\nContent-Length: 12\r\n\r\n0123456789ab".to_vec()
            }
            FuzzH1ReplyKind::OversizedHeaders => {
                let mut resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nX-Pad: ".to_vec();
                resp.resize(resp.len() + DOH_HTTP1_MAX_HEADER_BYTES + 256, b'a');
                resp.extend_from_slice(b"\r\nContent-Length: 12\r\n\r\n0123456789ab");
                resp
            }
            FuzzH1ReplyKind::OversizedBody => {
                let len = MAX_DOH_RESPONSE_BYTES + 1;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {len}\r\n\r\n"
                )
                .into_bytes()
            }
            FuzzH1ReplyKind::EmptyBody => {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
            FuzzH1ReplyKind::MidBodyEof => {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 48\r\n\r\nshort".to_vec()
            }
            FuzzH1ReplyKind::RawBytes(raw) => raw[..raw.len().min(256)].to_vec(),
        }
    }

    pub fn run_doh_h1_sequence(
        read_chunk: usize,
        write_chunk: usize,
        replies: &[FuzzH1ReplyKind],
        drop_early_at: Option<u8>,
        inject_fault: Option<u8>,
    ) {
        let Some(endpoint) = test_endpoint() else {
            return;
        };
        let key = DohServerKey::from_endpoint(SocketAddr::from(([192, 0, 2, 1], 443)), &endpoint);
        assert_eq!(key.authority.as_ref(), "dns.example.test");
        reset_clock();
        let (duplex, live) = FuzzDuplex::new(read_chunk.clamp(1, 64), write_chunk.clamp(1, 64));
        if let Some(fault) = inject_fault {
            match fault % 3 {
                0 => duplex.inner.s2c.lock().read_interrupted_once = true,
                1 => duplex.inner.c2s.lock().write_interrupted_once = true,
                _ => duplex.inner.c2s.lock().write_pending_once = true,
            }
        }
        let server_view = duplex.clone();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let timeline = Timeline::new(fuzz_now());
        let mut hs_fut = Box::pin(handshake_h1_conn::<FuzzDuplex, FuzzDnsTransport>(
            duplex, timeline,
        ));
        let mut conn = match hs_fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(c)) => Some(c),
            _ => {
                drop(hs_fut);
                drop(server_view);
                assert_eq!(live.load(Ordering::Relaxed), 0, "leaked H1 duplex handle");
                return;
            }
        };
        drop(hs_fut);
        if let Some(c) = conn.as_ref() {
            assert!(!c.is_expired(timeline.at(fuzz_now()), Duration::from_secs(30)));
        }

        for (idx, reply_kind) in replies.iter().take(6).enumerate() {
            let Some(current_conn) = conn.take() else {
                break;
            };
            let bytes = encode_h1_reply(reply_kind);
            let close_after = matches!(
                reply_kind,
                FuzzH1ReplyKind::MidBodyEof | FuzzH1ReplyKind::OkConnectionClose { .. }
            );
            let reuse = if idx == 0 {
                ConnReuse::Fresh
            } else {
                ConnReuse::Reused
            };
            let query = sample_dns_query(idx as u16 + 1);
            let _ = server_view.drain_client_bytes();
            let mut fut = Box::pin(execute_doh_h1_reusable::<FuzzDuplex, FuzzDnsTransport>(
                current_conn,
                &endpoint,
                &query,
                reuse,
            ));
            let drop_at = drop_early_at
                .filter(|_| idx == 0)
                .map(|n| usize::from(n % 8));
            let mut replied = false;
            let mut outcome = None;
            for step in 0..MAX_POLL_STEPS {
                if drop_at == Some(step) {
                    break;
                }
                if let Poll::Ready(res) = fut.as_mut().poll(&mut cx) {
                    outcome = Some(res);
                    break;
                }
                // Wait until the client has actually sent request bytes (after
                // any idle keep-alive probe on `ConnReuse::Reused`) before
                // delivering the HTTP/1.1 response, so Hyper does not reject it
                // as an unsolicited idle-connection message.
                if !replied && !server_view.drain_client_bytes().is_empty() {
                    replied = true;
                    server_view.push_server_bytes(&bytes);
                    if close_after {
                        server_view.close_server();
                    }
                }
            }
            drop(fut);
            let Some(out) = outcome else {
                break;
            };
            match out {
                DohSendOutcome::Reply((reply, next_conn)) => {
                    assert!(
                        !reply.packet.is_empty() && reply.packet.len() <= MAX_DOH_RESPONSE_BYTES,
                        "H1 reply violated RFC 8484 size bounds: {}",
                        reply.packet.len()
                    );
                    if matches!(reply_kind, FuzzH1ReplyKind::OkConnectionClose { .. }) {
                        assert!(
                            next_conn.is_none(),
                            "H1 Connection: close must not be returned to idle pool"
                        );
                    }
                    if let FuzzH1ReplyKind::OkKeepAlive {
                        age: Some(expected),
                        ..
                    } = reply_kind
                    {
                        assert_eq!(reply.age_secs, *expected);
                    }
                    match next_conn {
                        Some(c) => conn = Some(c),
                        None => break,
                    }
                }
                DohSendOutcome::Failed {
                    error,
                    retry,
                    h2_conn,
                } => {
                    match reply_kind {
                        FuzzH1ReplyKind::BadStatus { status } => {
                            if inject_fault.is_some()
                                && matches!(
                                    error,
                                    DnsError::Io {
                                        kind: io::ErrorKind::Interrupted,
                                        ..
                                    }
                                )
                            {
                                // Injected EINTR fired before Hyper parsed the status line.
                            } else {
                                let expected = if (201..=599).contains(status) {
                                    *status
                                } else {
                                    503
                                };
                                assert_eq!(
                                    error.http_status(),
                                    Some(expected),
                                    "unexpected H1 error for BadStatus({expected}): {error:?}"
                                );
                                assert_eq!(retry, RetryDisposition::Terminal);
                            }
                        }
                        FuzzH1ReplyKind::WrongContentType
                        | FuzzH1ReplyKind::MissingContentType
                        | FuzzH1ReplyKind::UnsupportedEncoding
                        | FuzzH1ReplyKind::OversizedBody
                        | FuzzH1ReplyKind::EmptyBody => {
                            assert_eq!(retry, RetryDisposition::Terminal);
                        }
                        _ => {
                            let _ = (error, retry, h2_conn);
                        }
                    }
                    break;
                }
            }
        }
        drop(conn);
        drop(server_view);
        assert_eq!(
            live.load(Ordering::Relaxed),
            0,
            "H1 DoH leaked duplex handle after teardown"
        );
    }

    // ── Track B.2: Inline HTTP/2 (drop safety + reuse) ───────────────────────

    pub fn run_doh_inline_h2_sequence(
        read_chunk: usize,
        write_chunk: usize,
        body_len: usize,
        data_chunk_size: usize,
        send_bad_status: bool,
        send_goaway_after: bool,
        drop_early_at: Option<u8>,
    ) {
        let Some(endpoint) = test_endpoint() else {
            return;
        };
        let key = DohServerKey::from_endpoint(SocketAddr::from(([192, 0, 2, 1], 443)), &endpoint);
        assert_eq!(key.authority.as_ref(), "dns.example.test");
        reset_clock();
        let (duplex, live) = FuzzDuplex::new(read_chunk.clamp(1, 128), write_chunk.clamp(1, 128));
        let server_view = duplex.clone();
        let mut server = MockH2Server::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let timeline = Timeline::new(fuzz_now());
        let mut hs_fut = Box::pin(handshake_inline_h2::<FuzzDuplex, FuzzDnsTransport>(
            duplex, timeline,
        ));
        let mut h2_opt = None;
        for _ in 0..32 {
            server.process_incoming(&server_view);
            if let Poll::Ready(res) = hs_fut.as_mut().poll(&mut cx) {
                if let Ok(conn) = res {
                    h2_opt = Some(conn);
                }
                break;
            }
        }
        drop(hs_fut);
        let Some(conn) = h2_opt else {
            drop(server_view);
            assert_eq!(
                live.load(Ordering::Relaxed),
                0,
                "inline H2 leaked duplex handle on handshake failure"
            );
            return;
        };

        let query = sample_dns_query(0x4242);
        let mut req_fut = Box::pin(
            execute_doh_inline_h2_reusable::<FuzzDuplex, FuzzDnsTransport>(
                conn,
                &endpoint,
                &query,
                ConnReuse::Fresh,
            ),
        );
        let mut replied = false;
        let drop_at = drop_early_at.map(|n| usize::from(n % 12));
        let mut outcome = None;
        for step in 0..MAX_POLL_STEPS {
            if drop_at == Some(step) {
                break;
            }
            if let Poll::Ready(res) = req_fut.as_mut().poll(&mut cx) {
                outcome = Some(res);
                break;
            }
            server.process_incoming(&server_view);
            if !replied && let Some(sid) = server.open_streams.pop_front() {
                replied = true;
                let status = if send_bad_status { 503 } else { 200 };
                let clamped_len = body_len.min(MAX_DOH_RESPONSE_BYTES + 2);
                let body = vec![0x5a; clamped_len];
                let hdrs = h2_response_headers_block(
                    status,
                    Some("application/dns-message"),
                    None,
                    None,
                    Some(15),
                );
                let frames = h2_encode_response_frames(
                    sid,
                    &hdrs,
                    &body,
                    data_chunk_size.clamp(1, 16_384),
                    false,
                );
                server_view.push_server_bytes(&frames);
                if send_goaway_after {
                    server_view.push_server_bytes(&h2_goaway_frame(sid, 0));
                }
            }
        }
        drop(req_fut);
        if let Some(DohSendOutcome::Reply((reply, next))) = outcome {
            assert!(
                !reply.packet.is_empty() && reply.packet.len() <= MAX_DOH_RESPONSE_BYTES,
                "inline H2 reply violated RFC 8484 size bounds: {}",
                reply.packet.len()
            );
            assert_eq!(reply.age_secs, 15);
            if send_goaway_after {
                if let Some(mut next_conn) = next {
                    // Drain any trailing GOAWAY bytes that remained unread in the
                    // chunked pipe after DATA(END_STREAM) completed, then verify
                    // the idle handle refuses further reuse immediately.
                    for _ in 0..MAX_POLL_STEPS {
                        if !next_conn.is_usable(timeline.at(fuzz_now()), Duration::from_secs(30)) {
                            break;
                        }
                        if Pin::new(&mut next_conn.driver).poll(&mut cx).is_ready() {
                            break;
                        }
                    }
                    assert!(
                        !next_conn.is_usable(timeline.at(fuzz_now()), Duration::from_secs(30)),
                        "inline H2 remained usable after receiving and processing GOAWAY"
                    );
                    drop(next_conn);
                }
            } else {
                drop(next);
            }
        }
        drop(server_view);
        assert_eq!(
            live.load(Ordering::Relaxed),
            0,
            "inline H2 leaked duplex handle on drop"
        );
    }

    // ── Track B.3: Multiplexed pooled HTTP/2 driver fuzzing ──────────────────

    #[derive(Clone, Debug)]
    pub enum FuzzH2PoolOp {
        OpenStream {
            txid: u16,
            reuse: bool,
        },
        PollDriver,
        PollStream {
            idx: u8,
        },
        CancelStream {
            idx: u8,
        },
        ReplyValid {
            body_len: u16,
            age: Option<u32>,
            chunk_size: u16,
        },
        ReplyBadStatus {
            status: u16,
        },
        ReplyBadContentType,
        ReplyUnsupportedEncoding,
        ReplyOversizedBody,
        RstStream {
            error_code: u32,
        },
        GoAway {
            error_code: u32,
        },
        PushRawBytes(Vec<u8>),
        InjectFault(u8),
        AdvanceClock {
            ms: u64,
        },
        TriggerShutdown,
        CloseServer,
    }

    pub fn run_doh_pooled_h2_sequence(
        idle_timeout_ms: u64,
        read_chunk: usize,
        write_chunk: usize,
        ops: &[FuzzH2PoolOp],
    ) {
        let Some(endpoint) = test_endpoint() else {
            return;
        };
        let key = DohServerKey::from_endpoint(SocketAddr::from(([192, 0, 2, 1], 443)), &endpoint);
        assert_eq!(key.authority.as_ref(), "dns.example.test");
        reset_clock();
        let (duplex, live) = FuzzDuplex::new(read_chunk.clamp(1, 256), write_chunk.clamp(1, 256));
        let server_view = duplex.clone();
        let mut server = MockH2Server::new();
        let shutdown = Arc::new(ShutdownSignal::new());
        let evict_count = Arc::new(AtomicUsize::new(0));
        let evict_count_cb = Arc::clone(&evict_count);
        let evicted_id = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let evicted_id_cb = Arc::clone(&evicted_id);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut hs_fut = Box::pin(handshake_pooled_h2::<FuzzDuplex, FuzzDnsTransport, _>(
            duplex,
            Duration::from_millis(idle_timeout_ms.clamp(10, 30_000)),
            Arc::clone(&shutdown),
            move |id| {
                evicted_id_cb.store(id, Ordering::Relaxed);
                evict_count_cb.fetch_add(1, Ordering::Relaxed);
            },
        ));
        let mut hs_out = None;
        for _ in 0..32 {
            server.process_incoming(&server_view);
            if let Poll::Ready(res) = hs_fut.as_mut().poll(&mut cx) {
                hs_out = Some(res);
                break;
            }
        }
        drop(hs_fut);
        let Some(Ok((handle, driver))) = hs_out else {
            drop(server_view);
            assert_eq!(
                live.load(Ordering::Relaxed),
                0,
                "pooled H2 leaked duplex handle on handshake failure"
            );
            return;
        };
        let handle_id = handle.id();
        assert_ne!(handle_id, 0);
        let mut driver_fut = Box::pin(driver);
        let mut driver_done = false;
        type BoxedStreamFut = Pin<
            Box<dyn Future<Output = DohSendOutcome<crate::dns::doh_response::DohExchangeReply>>>,
        >;
        let mut streams: Vec<BoxedStreamFut> = Vec::new();
        let mut last_sid = 0u32;

        let verify_outcome =
            |out: DohSendOutcome<crate::dns::doh_response::DohExchangeReply>| match out {
                DohSendOutcome::Reply(reply) => {
                    assert!(
                        !reply.packet.is_empty() && reply.packet.len() <= MAX_DOH_RESPONSE_BYTES,
                        "pooled H2 reply violated RFC 8484 size bounds: {}",
                        reply.packet.len()
                    );
                }
                DohSendOutcome::Failed {
                    error,
                    retry,
                    h2_conn,
                } => {
                    let _ = (error, retry, h2_conn);
                }
            };

        for op in ops.iter().take(48) {
            server.process_incoming(&server_view);
            match op {
                FuzzH2PoolOp::OpenStream { txid, reuse } => {
                    if streams.len() < 8 {
                        let h = handle.clone();
                        let ep = endpoint.clone();
                        let q = sample_dns_query(*txid);
                        let mode = if *reuse {
                            ConnReuse::Reused
                        } else {
                            ConnReuse::Fresh
                        };
                        let mut fut: BoxedStreamFut = Box::pin(async move {
                            send_doh_h2_request::<FuzzDnsTransport>(&h, &ep, &q, mode).await
                        });
                        match fut.as_mut().poll(&mut cx) {
                            Poll::Pending => streams.push(fut),
                            Poll::Ready(out) => verify_outcome(out),
                        }
                    }
                }
                FuzzH2PoolOp::PollDriver => {
                    if !driver_done && driver_fut.as_mut().poll(&mut cx).is_ready() {
                        driver_done = true;
                    }
                }
                FuzzH2PoolOp::PollStream { idx } => {
                    if !streams.is_empty() {
                        let i = usize::from(*idx) % streams.len();
                        if let Poll::Ready(out) = streams[i].as_mut().poll(&mut cx) {
                            drop(streams.swap_remove(i));
                            verify_outcome(out);
                        }
                    }
                }
                FuzzH2PoolOp::CancelStream { idx } => {
                    if !streams.is_empty() {
                        let i = usize::from(*idx) % streams.len();
                        drop(streams.swap_remove(i));
                    }
                }
                FuzzH2PoolOp::ReplyValid {
                    body_len,
                    age,
                    chunk_size,
                } => {
                    if let Some(sid) = server.open_streams.pop_front() {
                        last_sid = sid;
                        let body = vec![0x33; usize::from((*body_len).clamp(1, 512))];
                        let hdrs = h2_response_headers_block(
                            200,
                            Some("application/dns-message"),
                            None,
                            None,
                            *age,
                        );
                        server_view.push_server_bytes(&h2_encode_response_frames(
                            sid,
                            &hdrs,
                            &body,
                            usize::from((*chunk_size).max(1)),
                            false,
                        ));
                    }
                }
                FuzzH2PoolOp::ReplyBadStatus { status } => {
                    if let Some(sid) = server.open_streams.pop_front() {
                        last_sid = sid;
                        let hdrs = h2_response_headers_block(
                            if *status == 200 { 503 } else { *status },
                            Some("application/dns-message"),
                            None,
                            None,
                            None,
                        );
                        server_view.push_server_bytes(&h2_encode_response_frames(
                            sid,
                            &hdrs,
                            b"0123456789ab",
                            16,
                            false,
                        ));
                    }
                }
                FuzzH2PoolOp::ReplyBadContentType => {
                    if let Some(sid) = server.open_streams.pop_front() {
                        last_sid = sid;
                        let hdrs =
                            h2_response_headers_block(200, Some("text/plain"), None, None, None);
                        server_view.push_server_bytes(&h2_encode_response_frames(
                            sid,
                            &hdrs,
                            b"0123456789ab",
                            16,
                            false,
                        ));
                    }
                }
                FuzzH2PoolOp::ReplyUnsupportedEncoding => {
                    if let Some(sid) = server.open_streams.pop_front() {
                        last_sid = sid;
                        let hdrs = h2_response_headers_block(
                            200,
                            Some("application/dns-message"),
                            Some("gzip"),
                            None,
                            None,
                        );
                        server_view.push_server_bytes(&h2_encode_response_frames(
                            sid,
                            &hdrs,
                            b"0123456789ab",
                            16,
                            false,
                        ));
                    }
                }
                FuzzH2PoolOp::ReplyOversizedBody => {
                    if let Some(sid) = server.open_streams.pop_front() {
                        last_sid = sid;
                        let hdrs = h2_response_headers_block(
                            200,
                            Some("application/dns-message"),
                            None,
                            Some(MAX_DOH_RESPONSE_BYTES + 1),
                            None,
                        );
                        server_view.push_server_bytes(&h2_encode_response_frames(
                            sid,
                            &hdrs,
                            &[],
                            16,
                            true,
                        ));
                    }
                }
                FuzzH2PoolOp::RstStream { error_code } => {
                    if let Some(sid) = server.open_streams.pop_front() {
                        last_sid = sid;
                        server_view.push_server_bytes(&h2_rst_stream_frame(sid, *error_code % 14));
                    }
                }
                FuzzH2PoolOp::GoAway { error_code } => {
                    server_view.push_server_bytes(&h2_goaway_frame(last_sid, *error_code % 14));
                }
                FuzzH2PoolOp::PushRawBytes(raw) => {
                    server_view.push_server_bytes(&raw[..raw.len().min(128)]);
                }
                FuzzH2PoolOp::InjectFault(kind) => match kind % 5 {
                    0 => server_view.inner.s2c.lock().read_interrupted_once = true,
                    1 => server_view.inner.c2s.lock().write_interrupted_once = true,
                    2 => server_view.inner.c2s.lock().write_pending_once = true,
                    3 => {
                        server_view.inner.s2c.lock().read_error =
                            Some(io::ErrorKind::ConnectionReset)
                    }
                    _ => server_view.inner.c2s.lock().write_error = Some(io::ErrorKind::BrokenPipe),
                },
                FuzzH2PoolOp::AdvanceClock { ms } => {
                    advance_clock(Duration::from_millis((*ms).min(60_000)));
                }
                FuzzH2PoolOp::TriggerShutdown => shutdown.trigger(),
                FuzzH2PoolOp::CloseServer => server_view.close_server(),
            }
            if driver_done {
                assert!(
                    !handle.is_usable(),
                    "pooled H2 handle must not report usable after driver exited"
                );
            }
        }

        // Teardown: trigger shutdown, drive to completion, assert exact single eviction.
        shutdown.trigger();
        if !driver_done {
            for _ in 0..MAX_POLL_STEPS {
                if driver_fut.as_mut().poll(&mut cx).is_ready() {
                    driver_done = true;
                    break;
                }
            }
        }
        assert!(
            driver_done,
            "pooled H2 driver failed to exit after shutdown"
        );
        assert_eq!(
            evict_count.load(Ordering::Relaxed),
            1,
            "pooled H2 driver must invoke on_evict exactly once"
        );
        assert_eq!(
            evicted_id.load(Ordering::Relaxed),
            handle_id,
            "pooled H2 driver must pass its own handle id to on_evict"
        );
        assert!(
            !handle.is_usable(),
            "pooled H2 handle must be unusable after shutdown"
        );
        for mut fut in streams {
            let poll = fut.as_mut().poll(&mut cx);
            if let Poll::Ready(out) = poll {
                verify_outcome(out);
            }
        }
        drop(handle);
        drop(driver_fut);
        drop(server_view);
        assert_eq!(
            live.load(Ordering::Relaxed),
            0,
            "pooled H2 leaked duplex handle after shutdown"
        );
        let _ = (H2ConnAction::Keep, RetryDisposition::Terminal);
    }
}

#[cfg(all(test, any(feature = "tokio", feature = "smol", feature = "compio")))]
mod unit_tests {
    use std::io;

    use super::{
        ConnReuse, DohRequestPhase, H2ConnAction, H2ConnState, RetryDisposition, classify_h2_error,
    };
    use crate::error::{AioductError, Http2ErrorScope, HttpProtocolError};

    #[test]
    fn classify_h2_error_covers_tls_protocol_io_and_fallback_variants() {
        // TLS error is always Terminal + Evict.
        let tls = AioductError::Tls(crate::tls::TlsError::Handshake {
            message: "hs".to_owned(),
        });
        let d = classify_h2_error(
            &tls,
            true,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d.retry, RetryDisposition::Terminal);
        assert_eq!(d.conn, H2ConnAction::Evict);

        // HeaderTooLarge keeps an open connection, while Http2Protocol evicts it.
        let htl = AioductError::HttpProtocol(HttpProtocolError::HeaderTooLarge {
            version: None,
            message: "big".to_owned(),
        });
        let d_htl = classify_h2_error(
            &htl,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_htl.retry, RetryDisposition::Terminal);
        assert_eq!(d_htl.conn, H2ConnAction::Keep);

        let stream_proto = AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
            scope: Http2ErrorScope::Stream,
            reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
            message: "stream error".to_owned(),
        });
        let d_stream_proto = classify_h2_error(
            &stream_proto,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_stream_proto.retry, RetryDisposition::Terminal);
        assert_eq!(d_stream_proto.conn, H2ConnAction::Keep);

        let proto = AioductError::HttpProtocol(HttpProtocolError::Http2Protocol {
            scope: Http2ErrorScope::Connection,
            reason_code: HttpProtocolError::H2_PROTOCOL_ERROR,
            message: "p".to_owned(),
        });
        let d_proto = classify_h2_error(
            &proto,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_proto.retry, RetryDisposition::Terminal);
        assert_eq!(d_proto.conn, H2ConnAction::Evict);

        // Unmatched HttpProtocolError (e.g. BodyWriteAborted) -> Terminal + Evict.
        let bwa = AioductError::HttpProtocol(HttpProtocolError::BodyWriteAborted {
            message: "aborted".to_owned(),
        });
        let d_bwa = classify_h2_error(
            &bwa,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_bwa.retry, RetryDisposition::Terminal);
        assert_eq!(d_bwa.conn, H2ConnAction::Evict);

        // AioductError::Io retryable on reused/before-headers vs terminal on fresh or after-headers.
        let io_rst =
            AioductError::from_io_ref(&io::Error::new(io::ErrorKind::ConnectionReset, "rst"));
        let d_retry = classify_h2_error(
            &io_rst,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_retry.retry, RetryDisposition::Retryable);
        assert_eq!(d_retry.conn, H2ConnAction::Evict);

        let d_fresh = classify_h2_error(
            &io_rst,
            false,
            H2ConnState::Open,
            ConnReuse::Fresh,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_fresh.retry, RetryDisposition::Terminal);
        assert_eq!(d_fresh.conn, H2ConnAction::Evict);

        // Non-transport AioductError fallback -> Terminal + conn_action.
        let other = AioductError::InvalidUrl("bad".to_owned());
        let d_other = classify_h2_error(
            &other,
            false,
            H2ConnState::Open,
            ConnReuse::Reused,
            DohRequestPhase::BeforeHeaders,
        );
        assert_eq!(d_other.retry, RetryDisposition::Terminal);
        assert_eq!(d_other.conn, H2ConnAction::Keep);
    }

    #[test]
    fn execute_doh_inline_h2_reusable_handles_goaway_reset_and_idle_eof() {
        use std::collections::VecDeque;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use bytes::BytesMut;

        use super::{DohSendOutcome, execute_doh_inline_h2_reusable, handshake_inline_h2};
        use crate::core::time::Timeline;
        use crate::dns::config::parse_doh_endpoint_url;
        use crate::dns::driver::transport::{DnsTransport, TestAsyncIoTransport};
        use crate::h2_proto::frame::{self, Reason};

        struct CannedStream {
            incoming: VecDeque<u8>,
            eof: bool,
        }
        impl hyper::rt::Read for CannedStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                mut buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                if self.incoming.is_empty() {
                    if self.eof {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                let take = self.incoming.len().min(buf.remaining());
                let mut tmp = Vec::with_capacity(take);
                for _ in 0..take {
                    if let Some(b) = self.incoming.pop_front() {
                        tmp.push(b);
                    }
                }
                buf.put_slice(&tmp);
                Poll::Ready(Ok(()))
            }
        }
        impl hyper::rt::Write for CannedStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let ep = parse_doh_endpoint_url("https://dns.example.test/dns-query").unwrap();
        let query = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];

        // 1. Fresh inline H2 receives GOAWAY(0, NO_ERROR) -> ProvenUnprocessed + Retryable.
        let mut goaway_wire = BytesMut::new();
        frame::encode_settings(&[], &mut goaway_wire);
        frame::encode_goaway(0, Reason::NoError, &mut goaway_wire);
        let res1 = smol::block_on(async {
            let timeline = Timeline::new(TestAsyncIoTransport::now());
            let h2 = handshake_inline_h2::<_, TestAsyncIoTransport>(
                CannedStream {
                    incoming: goaway_wire.iter().copied().collect(),
                    eof: true,
                },
                timeline,
            )
            .await
            .unwrap();
            execute_doh_inline_h2_reusable::<_, TestAsyncIoTransport>(
                h2,
                &ep,
                &query,
                ConnReuse::Fresh,
            )
            .await
        });
        assert!(matches!(
            res1,
            DohSendOutcome::Failed {
                retry: RetryDisposition::Retryable,
                ..
            }
        ));

        // 2. Fresh inline H2 receives RST_STREAM(1, INTERNAL_ERROR) -> Failed + Terminal.
        let mut rst_wire = BytesMut::new();
        frame::encode_settings(&[], &mut rst_wire);
        frame::encode_rst_stream(1, Reason::InternalError, &mut rst_wire);
        let res2 = smol::block_on(async {
            let timeline = Timeline::new(TestAsyncIoTransport::now());
            let h2 = handshake_inline_h2::<_, TestAsyncIoTransport>(
                CannedStream {
                    incoming: rst_wire.iter().copied().collect(),
                    eof: false,
                },
                timeline,
            )
            .await
            .unwrap();
            execute_doh_inline_h2_reusable::<_, TestAsyncIoTransport>(
                h2,
                &ep,
                &query,
                ConnReuse::Fresh,
            )
            .await
        });
        assert!(matches!(
            res2,
            DohSendOutcome::Failed {
                retry: RetryDisposition::Terminal,
                ..
            }
        ));

        // 3. Reused inline H2 sees clean idle EOF on probe -> UnexpectedEof + Retryable.
        let mut eof_wire = BytesMut::new();
        frame::encode_settings(&[], &mut eof_wire);
        let res3 = smol::block_on(async {
            let timeline = Timeline::new(TestAsyncIoTransport::now());
            let h2 = handshake_inline_h2::<_, TestAsyncIoTransport>(
                CannedStream {
                    incoming: eof_wire.iter().copied().collect(),
                    eof: true,
                },
                timeline,
            )
            .await
            .unwrap();
            execute_doh_inline_h2_reusable::<_, TestAsyncIoTransport>(
                h2,
                &ep,
                &query,
                ConnReuse::Reused,
            )
            .await
        });
        assert!(matches!(
            res3,
            DohSendOutcome::Failed {
                error: crate::dns::DnsError::UnexpectedEof,
                retry: RetryDisposition::Retryable,
                ..
            }
        ));
    }
}
