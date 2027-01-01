//! Driver-layer persistent and multiplexed DNS connection pool.
//!
//! Strictly isolated inside `dns::driver` with zero changes to pure Sans-IO
//! state machines (`ExchangeMachine`, `LookupMachine`, `wire`, `cache`):
//! - **Built-in runtimes (`TokioRuntime`, `SmolRuntime`, `CompioRuntime`)**:
//!   single-flight dial coalescing plus runtime-scoped background connection
//!   drivers delivering RFC 8484 §5.2 DoH HTTP/2 multiplexing, HTTP/1.1 DoH
//!   keep-alive, RFC 8484 over RFC 9114 multiplexed DoH3 connection reuse,
//!   RFC 9250 §4.2 / §4.4 multiplexed DoQ connection reuse, and RFC 7766
//!   §6.2 / §7 & RFC 7858 §3.4 pipelined DoT and TCP connection reuse.
//!   - `TokioRuntime` buckets are scoped by `tokio::runtime::Id` with a
//!     per-runtime drop sentinel so distinct `BlockingTokioClient` sessions or
//!     Tokio runtimes never cross-pollinate or hang.
//!   - `SmolRuntime` uses a resolver-owned `Send + Sync` bucket torn down
//!     immediately via [`ShutdownSignal`] when [`DnsConnPool`] drops.
//!   - `CompioRuntime` (`!Send`) uses a thread-local bucket keyed by
//!     `(resolver_id, runtime_waker)` with a per-runtime drop sentinel so
//!     `!Send` sockets stay strictly on their owning `compio_runtime::Runtime`
//!     and drop synchronously when that runtime drops.
//! - **Custom `RuntimeCompletion` runtimes (`AsyncIoTransport<R>`)**:
//!   zero-background-task idle keep-alive reuse for TCP, DoT, DoH HTTP/1.1,
//!   and inline DoH HTTP/2 keyed by `TypeId::of::<R>()` with idle expiration
//!   measured strictly on `R::now()`.

#![forbid(unsafe_code)]

#[cfg(any(feature = "doh", all(feature = "dns", feature = "__fuzz")))]
pub(super) mod doh;
#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
pub(super) mod doh3;
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
pub(super) mod doq;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) mod framed;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) mod sync;

use std::any::TypeId;
#[cfg(feature = "compio")]
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use std::future::Future;
use std::io;
use std::net::SocketAddr;
#[cfg(feature = "compio")]
use std::rc::Rc;
use std::sync::Arc;
#[cfg(feature = "tokio")]
use std::sync::Weak;
#[cfg(feature = "compio")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "compio")]
use std::task::Waker;
use std::time::{Duration, Instant};

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use bytes::Bytes;
use parking_lot::Mutex;

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use self::doh::{ActiveStreamGuard, PooledH2Handle};
#[cfg(feature = "doh")]
use self::doh::{
    DohSendOutcome, DohServerKey, IdleH1Conn, IdleInlineH2Conn, execute_doh_h1_reusable,
    execute_doh_inline_h2_reusable, handshake_h1_conn, handshake_inline_h2,
};
#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
use self::doh::{handshake_pooled_h2, send_doh_h2_request_with_guard};
#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use self::doh3::{Doh3MuxDriver, Doh3MuxHandle, Doh3SendOutcome, connect_doh3, new_doh3_mux};
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use self::doq::{DoqMuxDriver, DoqMuxHandle, DoqSendOutcome, connect_doq, new_doq_mux};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
use self::framed::new_framed_mux;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use self::framed::{FramedMuxHandle, FramedSendOutcome};
#[cfg(feature = "compio")]
use self::sync::next_pool_id;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use self::sync::{DialLeaderGuard, DialOutcome, DialSlot, ShutdownSignal};
#[cfg(feature = "dot")]
use super::dot::validate_dot_port;
#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use super::quic::EstablishedDnsQuic;
#[cfg(any(
    feature = "dot",
    feature = "doh",
    all(
        any(feature = "doq", feature = "doh3"),
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
use super::tls::DnsTlsConfig;
#[cfg(any(feature = "dot", feature = "doh"))]
use super::tls::connect_dns_tls;
#[cfg(feature = "dot")]
use super::tls::verify_dot_alpn;
#[cfg(feature = "doh")]
use super::tls::{DohHttpVersion, verify_doh_alpn};
use super::transport::{
    AsyncIoTcpStream, DnsTransport, FramedDnsQuery, framed_dns_exchange, map_connect_error,
};
use crate::core::time::{MonoTime, Timeline};
use crate::dns::DnsError;
#[cfg(any(
    feature = "doh",
    all(
        feature = "doh3",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
use crate::dns::config::ValidatedDohEndpoint;
#[cfg(any(
    feature = "dot",
    all(
        feature = "doq",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
use crate::dns::config::ValidatedTlsServerName;
#[cfg(any(
    feature = "doh",
    all(
        feature = "doh3",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
use crate::dns::doh_response::{DohExchangeReply, MAX_DOH_RESPONSE_BYTES};
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use crate::dns::doq_proto::{encode_doq_query_frame, validate_doq_port};
use crate::dns::wire::TCP_LENGTH_PREFIX_LEN;
#[cfg(any(feature = "dot", feature = "doh"))]
use crate::tls::TlsStream;

/// Whether a pooled exchange is using a freshly dialed connection or a
/// reused/coalesced connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConnReuse {
    Fresh,
    Reused,
}

/// Whether a failed pooled exchange attempt may be retried transparently on a
/// fresh connection.
#[cfg(any(
    feature = "doh",
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RetryDisposition {
    Retryable,
    Terminal,
}

/// Pool eviction action for a multiplexed HTTP/2 DoH connection after a
/// request failure.
#[cfg(any(
    all(
        feature = "doh",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    ),
    all(feature = "dns", feature = "__fuzz")
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum H2ConnAction {
    Keep,
    Evict,
}

/// Whether a DoH checkout should coalesce onto an in-flight dial or start a
/// fresh dial immediately (after observing an HTTP/1.1 peer).
#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DialWaitPolicy {
    WaitForInFlightDial,
    BypassInFlightDial,
}

/// Whether a DoH checkout may reuse an idle HTTP/1.1 keep-alive connection or
/// must bypass idle H1 sockets to dial fresh on retry.
#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdleH1Policy {
    AllowIdle,
    DialFresh,
}

/// Pool lookup key for persistent TCP (`tls_server_name == None`) and DoT
/// (`tls_server_name == Some(sni)`) connections.
#[cfg(any(
    feature = "dot",
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test
))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct FramedServerKey {
    pub(super) addr: SocketAddr,
    pub(super) tls_server_name: Option<Arc<str>>,
}

/// Pool lookup key for persistent RFC 9250 DNS-over-QUIC connections.
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct DoqServerKey {
    pub(super) addr: SocketAddr,
    pub(super) tls_server_name: Arc<str>,
}

/// Pool lookup key for persistent RFC 8484 DNS-over-HTTP/3 connections.
#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Doh3ServerKey {
    addr: SocketAddr,
    tls_server_name: Arc<str>,
    authority: Arc<str>,
}

#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
impl Doh3ServerKey {
    fn from_endpoint(addr: SocketAddr, endpoint: &ValidatedDohEndpoint) -> Self {
        Self {
            addr,
            tls_server_name: Arc::from(endpoint.tls_server_name.as_str()),
            authority: Arc::from(endpoint.authority.as_str()),
        }
    }
}

#[cfg(feature = "tokio")]
type TokioStream = crate::runtime::tokio_rt::TokioIo<tokio::net::TcpStream>;
#[cfg(feature = "smol")]
type SmolStream = crate::runtime::smol_rt::SmolIo<smol::net::TcpStream>;
#[cfg(feature = "compio")]
type CompioStream =
    crate::runtime::compio_rt::CompioIo<compio_runtime::fd::PollFd<compio_net::SocketWithState>>;

/// Internal tuning bounds for [`DnsConnPool`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct DnsPoolConfig {
    /// Idle timeout for plain DNS-over-TCP connections (RFC 7766 §6.2.3).
    pub(crate) tcp_idle_timeout: Duration,
    /// Idle timeout for encrypted DoT / DoH / DoQ / DoH3 connections
    /// (RFC 7858 §3.4 / RFC 8484 §5.2 / RFC 9250 §4.4).
    #[cfg(any(
        feature = "dot",
        feature = "doh",
        all(
            any(feature = "doq", feature = "doh3"),
            any(feature = "tokio", feature = "smol", feature = "compio", test)
        )
    ))]
    pub(crate) encrypted_idle_timeout: Duration,
    /// Maximum concurrent pipelined in-flight queries per TCP or DoT connection.
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    pub(crate) max_in_flight_per_conn: usize,
    /// Maximum idle non-multiplexed connections cached per server key.
    pub(crate) max_idle_per_key: usize,
    /// Maximum distinct server keys cached per runtime bucket.
    pub(crate) max_server_buckets: usize,
}

impl Default for DnsPoolConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl DnsPoolConfig {
    pub(crate) const fn default_config() -> Self {
        Self {
            tcp_idle_timeout: Duration::from_secs(10),
            #[cfg(any(
                feature = "dot",
                feature = "doh",
                all(
                    any(feature = "doq", feature = "doh3"),
                    any(feature = "tokio", feature = "smol", feature = "compio", test)
                )
            ))]
            encrypted_idle_timeout: Duration::from_secs(30),
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
            max_in_flight_per_conn: 64,
            max_idle_per_key: 4,
            max_server_buckets: 64,
        }
    }
}

// ── Per-runtime connection bucket (shared by Tokio, Smol, and Compio) ────────

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
struct FramedEntry {
    conn: Option<FramedMuxHandle>,
    dial: Option<Arc<DialSlot>>,
    last_touched: u64,
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
struct DohEntry<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    h2: Option<PooledH2Handle>,
    h1_idle: VecDeque<IdleH1Conn<TlsStream<S>>>,
    dial: Option<Arc<DialSlot>>,
    last_touched: u64,
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
impl<S> Default for DohEntry<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn default() -> Self {
        Self {
            h2: None,
            h1_idle: VecDeque::new(),
            dial: None,
            last_touched: 0,
        }
    }
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
trait QuicMuxHandle: Clone {
    fn id(&self) -> u64;
    fn is_usable(&self, now: MonoTime) -> bool;
    fn retire(&self);
}

#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
impl QuicMuxHandle for DoqMuxHandle {
    fn id(&self) -> u64 {
        DoqMuxHandle::id(self)
    }

    fn is_usable(&self, now: MonoTime) -> bool {
        DoqMuxHandle::is_usable(self, now)
    }

    fn retire(&self) {
        DoqMuxHandle::retire(self);
    }
}

#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
impl QuicMuxHandle for Doh3MuxHandle {
    fn id(&self) -> u64 {
        Doh3MuxHandle::id(self)
    }

    fn is_usable(&self, now: MonoTime) -> bool {
        Doh3MuxHandle::is_usable(self, now)
    }

    fn retire(&self) {
        Doh3MuxHandle::retire(self);
    }
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
struct QuicPoolEntry<H> {
    conn: Option<H>,
    dial: Option<Arc<DialSlot>>,
    last_touched: u64,
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
trait QuicPoolKey<S>: Eq + std::hash::Hash + Clone + 'static
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    type Handle: QuicMuxHandle;

    fn map_mut(bucket: &mut RuntimeBucket<S>) -> &mut HashMap<Self, QuicPoolEntry<Self::Handle>>;
}

#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
impl<S> QuicPoolKey<S> for DoqServerKey
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    type Handle = DoqMuxHandle;

    fn map_mut(bucket: &mut RuntimeBucket<S>) -> &mut HashMap<Self, QuicPoolEntry<Self::Handle>> {
        &mut bucket.doq
    }
}

#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
impl<S> QuicPoolKey<S> for Doh3ServerKey
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    type Handle = Doh3MuxHandle;

    fn map_mut(bucket: &mut RuntimeBucket<S>) -> &mut HashMap<Self, QuicPoolEntry<Self::Handle>> {
        &mut bucket.doh3
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) struct RuntimeBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    framed: HashMap<FramedServerKey, FramedEntry>,
    #[cfg(feature = "doh")]
    doh: HashMap<DohServerKey, DohEntry<S>>,
    #[cfg(any(feature = "doh", feature = "doq", feature = "doh3"))]
    timeline: Option<Timeline>,
    #[cfg(feature = "doq")]
    doq: HashMap<DoqServerKey, QuicPoolEntry<DoqMuxHandle>>,
    #[cfg(feature = "doh3")]
    doh3: HashMap<Doh3ServerKey, QuicPoolEntry<Doh3MuxHandle>>,
    touch_seq: u64,
    #[cfg(not(feature = "doh"))]
    _stream: std::marker::PhantomData<fn() -> S>,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<S> RuntimeBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    pub(super) fn new() -> Self {
        Self {
            framed: HashMap::new(),
            #[cfg(feature = "doh")]
            doh: HashMap::new(),
            #[cfg(any(feature = "doh", feature = "doq", feature = "doh3"))]
            timeline: None,
            #[cfg(feature = "doq")]
            doq: HashMap::new(),
            #[cfg(feature = "doh3")]
            doh3: HashMap::new(),
            touch_seq: 0,
            #[cfg(not(feature = "doh"))]
            _stream: std::marker::PhantomData,
        }
    }

    #[cfg(any(feature = "doh", feature = "doq", feature = "doh3"))]
    fn timeline(&mut self, instant: Instant) -> Timeline {
        *self.timeline.get_or_insert_with(|| Timeline::new(instant))
    }

    #[cfg(feature = "doh")]
    fn at_instant(&mut self, instant: Instant) -> MonoTime {
        self.timeline(instant).at(instant)
    }

    fn next_touch(&mut self) -> u64 {
        self.touch_seq = self.touch_seq.wrapping_add(1);
        self.touch_seq
    }

    fn ensure_framed_capacity(&mut self, key: &FramedServerKey, max_buckets: usize) {
        if self.framed.contains_key(key) || self.framed.len() < max_buckets.max(1) {
            return;
        }
        // Prefer evicting an idle/closed entry without an active dial; fall
        // back to the least-recently-touched entry if all buckets are busy.
        let evict_key = self
            .framed
            .iter()
            .filter(|(_, e)| e.dial.is_none() && e.conn.as_ref().is_none_or(|c| !c.is_usable()))
            .min_by_key(|(_, e)| e.last_touched)
            .or_else(|| self.framed.iter().min_by_key(|(_, e)| e.last_touched))
            .map(|(k, _)| k.clone());
        if let Some(k) = evict_key {
            self.framed.remove(&k);
        }
    }

    #[cfg(feature = "doh")]
    fn ensure_doh_capacity(
        &mut self,
        key: &DohServerKey,
        max_buckets: usize,
    ) -> Option<DohEntry<S>> {
        if self.doh.contains_key(key) || self.doh.len() < max_buckets.max(1) {
            return None;
        }
        let evict_key = self
            .doh
            .iter()
            .filter(|(_, e)| e.dial.is_none() && e.h2.as_ref().is_none_or(|h| !h.is_usable()))
            .min_by_key(|(_, e)| e.last_touched)
            .or_else(|| self.doh.iter().min_by_key(|(_, e)| e.last_touched))
            .map(|(k, _)| k.clone());
        evict_key.and_then(|k| self.doh.remove(&k))
    }

    #[cfg(any(feature = "doq", feature = "doh3"))]
    fn ensure_quic_capacity<K: QuicPoolKey<S>>(
        &mut self,
        key: &K,
        now: MonoTime,
        max_buckets: usize,
    ) -> Option<QuicPoolEntry<K::Handle>> {
        let map = K::map_mut(self);
        if map.contains_key(key) || map.len() < max_buckets.max(1) {
            return None;
        }
        let evict_key = map
            .iter()
            .filter(|(_, e)| e.dial.is_none() && e.conn.as_ref().is_none_or(|c| !c.is_usable(now)))
            .min_by_key(|(_, e)| e.last_touched)
            .or_else(|| {
                map.iter()
                    .filter(|(_, e)| e.dial.is_none())
                    .min_by_key(|(_, e)| e.last_touched)
            })
            .or_else(|| map.iter().min_by_key(|(_, e)| e.last_touched))
            .map(|(k, _)| k.clone());
        evict_key.and_then(|k| map.remove(&k))
    }
}

/// Abstract lock/cell accessor unifying `Arc<Mutex<RuntimeBucket<S>>>`
/// (`Send` runtimes) and `Rc<RefCell<RuntimeBucket<S>>>` (`!Send` Compio).
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) trait BucketAccess<S>: 'static
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn with_bucket<R>(&self, f: impl FnOnce(&mut RuntimeBucket<S>) -> R) -> R;
    fn clone_access(&self) -> Self;
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<S> BucketAccess<S> for Arc<Mutex<RuntimeBucket<S>>>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn with_bucket<R>(&self, f: impl FnOnce(&mut RuntimeBucket<S>) -> R) -> R {
        let mut guard = self.lock();
        f(&mut guard)
    }

    fn clone_access(&self) -> Self {
        Arc::clone(self)
    }
}

#[cfg(any(feature = "compio", test))]
impl<S> BucketAccess<S> for std::rc::Rc<std::cell::RefCell<RuntimeBucket<S>>>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn with_bucket<R>(&self, f: impl FnOnce(&mut RuntimeBucket<S>) -> R) -> R {
        let mut guard = self.borrow_mut();
        f(&mut guard)
    }

    fn clone_access(&self) -> Self {
        std::rc::Rc::clone(self)
    }
}

/// Installs a new multiplexed QUIC handle (`DoqMuxHandle` or `Doh3MuxHandle`)
/// into its runtime bucket and spawns its background driver onto the owning
/// runtime (installing BEFORE spawning so immediate driver exit can never race
/// ahead of bucket insertion).
#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
trait QuicMuxSpawner<BucketStream, T, K>
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    K: QuicPoolKey<BucketStream>,
{
    type Bucket: BucketAccess<BucketStream>;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<T>,
        bucket: &Self::Bucket,
        key: &K,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> K::Handle;
}

/// Shared pooled QUIC (DoQ & DoH3) acquisition helpers (deduplicated across
/// Tokio, Smol, Compio, and fake runtimes).
#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
enum QuicAcquire<H> {
    UseHandle(H),
    WaitDial(Arc<DialSlot>),
    LeadDial(Arc<DialSlot>),
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn retire_quic_handle<H: QuicMuxHandle>(handle: Option<H>) {
    if let Some(conn) = handle {
        conn.retire();
    }
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn retire_quic_entry<H: QuicMuxHandle>(entry: Option<QuicPoolEntry<H>>) {
    if let Some(evicted) = entry {
        retire_quic_handle(evicted.conn);
        drop(evicted.dial);
    }
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn acquire_quic_from_bucket<BucketStream, B, K>(
    bucket: &B,
    key: &K,
    now: MonoTime,
    config: DnsPoolConfig,
) -> QuicAcquire<K::Handle>
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
    K: QuicPoolKey<BucketStream>,
{
    let mut evicted_entry = None;
    let mut expired_conn = None;
    let decision = bucket.with_bucket(|b| {
        let touch = b.next_touch();
        evicted_entry = b.ensure_quic_capacity(key, now, config.max_server_buckets);
        let entry = K::map_mut(b).entry(key.clone()).or_insert(QuicPoolEntry {
            conn: None,
            dial: None,
            last_touched: touch,
        });
        entry.last_touched = touch;

        if let Some(handle) = &entry.conn {
            if handle.is_usable(now) {
                return QuicAcquire::UseHandle(handle.clone());
            }
            expired_conn = entry.conn.take();
        }
        if let Some(dial) = &entry.dial {
            return QuicAcquire::WaitDial(Arc::clone(dial));
        }
        let slot = Arc::new(DialSlot::new());
        entry.dial = Some(Arc::clone(&slot));
        QuicAcquire::LeadDial(slot)
    });
    retire_quic_handle(expired_conn);
    retire_quic_entry(evicted_entry);
    decision
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn clear_quic_dial<BucketStream, B, K>(bucket: &B, key: &K, slot_id: u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
    K: QuicPoolKey<BucketStream>,
{
    let mut cleared_dial = None;
    bucket.with_bucket(|b| {
        if let Some(entry) = K::map_mut(b).get_mut(key)
            && entry.dial.as_ref().is_some_and(|d| d.id() == slot_id)
        {
            cleared_dial = entry.dial.take();
        }
    });
    drop(cleared_dial);
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn evict_quic_id<BucketStream, B, K>(bucket: &B, key: &K, conn_id: u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
    K: QuicPoolKey<BucketStream>,
{
    let mut evicted_conn = None;
    bucket.with_bucket(|b| {
        if let Some(entry) = K::map_mut(b).get_mut(key)
            && entry.conn.as_ref().is_some_and(|c| c.id() == conn_id)
        {
            evicted_conn = entry.conn.take();
        }
    });
    retire_quic_handle(evicted_conn);
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn install_quic_handle<BucketStream, B, K>(
    bucket: &B,
    key: &K,
    handle: K::Handle,
    now: MonoTime,
    config: DnsPoolConfig,
) where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
    K: QuicPoolKey<BucketStream>,
{
    let mut evicted_entry = None;
    let mut replaced_conn = None;
    bucket.with_bucket(|b| {
        let touch = b.next_touch();
        evicted_entry = b.ensure_quic_capacity(key, now, config.max_server_buckets);
        let entry = K::map_mut(b).entry(key.clone()).or_insert(QuicPoolEntry {
            conn: None,
            dial: None,
            last_touched: touch,
        });
        entry.last_touched = touch;
        replaced_conn = entry.conn.replace(handle);
    });
    retire_quic_handle(replaced_conn);
    retire_quic_entry(evicted_entry);
}

/// Pair a new [`DoqMuxHandle`] + [`DoqMuxDriver`] with bucket eviction wiring
/// and install the handle into `bucket` BEFORE the caller spawns `driver.run()`.
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn create_and_install_doq_mux<BucketStream, T, B>(
    established: EstablishedDnsQuic<T>,
    bucket: &B,
    key: &DoqServerKey,
    config: DnsPoolConfig,
    shutdown: Arc<ShutdownSignal>,
) -> (DoqMuxHandle, DoqMuxDriver<T, impl FnOnce(u64) + 'static>)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<BucketStream>,
{
    let evict_bucket = bucket.clone_access();
    let evict_key = key.clone();
    let timeline = established.timeline;
    let (handle, driver) = new_doq_mux::<T, _>(
        established,
        config.encrypted_idle_timeout,
        config.max_in_flight_per_conn,
        shutdown,
        move |conn_id| evict_quic_id(&evict_bucket, &evict_key, conn_id),
    );
    install_quic_handle(bucket, key, handle.clone(), timeline.at(T::now()), config);
    (handle, driver)
}

/// Target upstream server address, SNI, and TLS configuration for a pooled
/// RFC 9250 DoQ exchange.
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
struct DoqPoolTarget<'a> {
    server: SocketAddr,
    tls_server_name: &'a ValidatedTlsServerName,
    tls_config: &'a DnsTlsConfig,
}

/// Execute one RFC 9250 DNS-over-QUIC exchange over a pooled [`RuntimeBucket`]
/// across `Send` (`TokioRuntime`, `SmolRuntime`, `FakeRuntime`) and `!Send`
/// (`CompioRuntime`, `FakeLocalRuntime`) runtimes with single-flight dial
/// coalescing and concurrent stream reuse.
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
async fn execute_pooled_doq<BucketStream, T, Spawner>(
    bucket: &Spawner::Bucket,
    target: DoqPoolTarget<'_>,
    framed_query: Bytes,
    config: DnsPoolConfig,
    shutdown: &Arc<ShutdownSignal>,
    mut spawner: Spawner,
) -> Result<Vec<u8>, DnsError>
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    Spawner: QuicMuxSpawner<BucketStream, T, DoqServerKey>,
{
    let key = DoqServerKey {
        addr: target.server,
        tls_server_name: Arc::from(target.tls_server_name.as_str()),
    };
    let timeline = bucket.with_bucket(|b| b.timeline(T::now()));
    let mut retried = false;

    loop {
        let (handle, reuse) =
            match acquire_quic_from_bucket(bucket, &key, timeline.at(T::now()), config) {
                QuicAcquire::UseHandle(handle) => (handle, ConnReuse::Reused),
                QuicAcquire::WaitDial(slot) => match slot.wait().await {
                    DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                    #[cfg(feature = "doh")]
                    DialOutcome::NegotiatedHttp1 => continue,
                    DialOutcome::Failed(err) => return Err(err),
                },
                QuicAcquire::LeadDial(slot) => {
                    let clear_bucket = bucket.clone_access();
                    let clear_key = key.clone();
                    let guard = DialLeaderGuard::new(slot, move |slot_id| {
                        clear_quic_dial(&clear_bucket, &clear_key, slot_id);
                    });

                    let established = match connect_doq::<T>(
                        target.server,
                        target.tls_server_name,
                        target.tls_config,
                        config.encrypted_idle_timeout,
                        timeline,
                    )
                    .await
                    {
                        Ok(est) => est,
                        Err(err) => {
                            guard.complete(DialOutcome::Failed(err.clone()));
                            return Err(err);
                        }
                    };

                    let handle = spawner.install_and_spawn(
                        established,
                        bucket,
                        &key,
                        config,
                        Arc::clone(shutdown),
                    );
                    guard.complete(DialOutcome::Ready);
                    (handle, ConnReuse::Fresh)
                }
            };

        match handle.send_query(framed_query.clone(), reuse).await {
            DoqSendOutcome::Reply(reply) => return Ok(reply),
            DoqSendOutcome::Failed { error, retry } => {
                if retry == RetryDisposition::Retryable && !retried {
                    evict_quic_id(bucket, &key, handle.id());
                    retried = true;
                    continue;
                } else if !handle.is_usable(timeline.at(T::now())) {
                    evict_quic_id(bucket, &key, handle.id());
                }
                return Err(error);
            }
        }
    }
}

/// Pair a new [`Doh3MuxHandle`] + [`Doh3MuxDriver`] with bucket eviction
/// wiring and install the handle into `bucket` BEFORE the caller spawns
/// `driver.run()`.
#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn create_and_install_doh3_mux<BucketStream, T, B>(
    established: EstablishedDnsQuic<T>,
    bucket: &B,
    key: &Doh3ServerKey,
    config: DnsPoolConfig,
    shutdown: Arc<ShutdownSignal>,
) -> (Doh3MuxHandle, Doh3MuxDriver<T, impl FnOnce(u64) + 'static>)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<BucketStream>,
{
    let evict_bucket = bucket.clone_access();
    let evict_key = key.clone();
    let timeline = established.timeline;
    let (handle, driver) = new_doh3_mux::<T, _>(
        established,
        config.encrypted_idle_timeout,
        config.max_in_flight_per_conn,
        shutdown,
        move |conn_id| evict_quic_id(&evict_bucket, &evict_key, conn_id),
    );
    install_quic_handle(bucket, key, handle.clone(), timeline.at(T::now()), config);
    (handle, driver)
}

/// Target upstream server address, validated endpoint, and TLS configuration
/// for a pooled RFC 8484 DoH3 exchange.
#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
struct Doh3PoolTarget<'a> {
    server: SocketAddr,
    endpoint: &'a Arc<ValidatedDohEndpoint>,
    tls_config: &'a DnsTlsConfig,
}

/// Execute one RFC 8484 DNS-over-HTTP/3 exchange over a pooled
/// [`RuntimeBucket`] across `Send` (`TokioRuntime`, `SmolRuntime`,
/// `FakeRuntime`) and `!Send` (`CompioRuntime`, `FakeLocalRuntime`) runtimes
/// with single-flight dial coalescing and concurrent HTTP/3 stream reuse.
#[cfg(all(
    feature = "doh3",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
async fn execute_pooled_doh3<BucketStream, T, Spawner>(
    bucket: &Spawner::Bucket,
    target: Doh3PoolTarget<'_>,
    packet: Bytes,
    config: DnsPoolConfig,
    shutdown: &Arc<ShutdownSignal>,
    mut spawner: Spawner,
) -> Result<DohExchangeReply, DnsError>
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    Spawner: QuicMuxSpawner<BucketStream, T, Doh3ServerKey>,
{
    validate_doh_query_packet_len(&packet)?;

    let key = Doh3ServerKey::from_endpoint(target.server, target.endpoint);
    let timeline = bucket.with_bucket(|b| b.timeline(T::now()));
    let mut retried = false;

    loop {
        let (handle, reuse) =
            match acquire_quic_from_bucket(bucket, &key, timeline.at(T::now()), config) {
                QuicAcquire::UseHandle(handle) => (handle, ConnReuse::Reused),
                QuicAcquire::WaitDial(slot) => match slot.wait().await {
                    DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                    #[cfg(feature = "doh")]
                    DialOutcome::NegotiatedHttp1 => continue,
                    DialOutcome::Failed(err) => return Err(err),
                },
                QuicAcquire::LeadDial(slot) => {
                    let clear_bucket = bucket.clone_access();
                    let clear_key = key.clone();
                    let guard = DialLeaderGuard::new(slot, move |slot_id| {
                        clear_quic_dial(&clear_bucket, &clear_key, slot_id);
                    });

                    let established = match connect_doh3::<T>(
                        target.server,
                        target.endpoint.tls_server_name.as_str(),
                        target.tls_config,
                        config.encrypted_idle_timeout,
                        timeline,
                    )
                    .await
                    {
                        Ok(est) => est,
                        Err(err) => {
                            guard.complete(DialOutcome::Failed(err.clone()));
                            return Err(err);
                        }
                    };

                    let handle = spawner.install_and_spawn(
                        established,
                        bucket,
                        &key,
                        config,
                        Arc::clone(shutdown),
                    );
                    guard.complete(DialOutcome::Ready);
                    (handle, ConnReuse::Fresh)
                }
            };

        match handle
            .send_query(Arc::clone(target.endpoint), packet.clone(), reuse)
            .await
        {
            Doh3SendOutcome::Reply(reply) => return Ok(reply),
            Doh3SendOutcome::Failed { error, retry } => {
                if !handle.is_usable(timeline.at(T::now())) {
                    evict_quic_id(bucket, &key, handle.id());
                }
                if retry == RetryDisposition::Retryable && !retried {
                    retried = true;
                    continue;
                }
                return Err(error);
            }
        }
    }
}

/// Installs a new [`FramedMuxHandle`] into its runtime bucket and spawns its
/// [`FramedMuxDriver`] onto the owning runtime (installing BEFORE spawning so
/// immediate driver exit can never race ahead of bucket insertion).
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
trait FramedMuxSpawner<BucketStream, S, T>
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
{
    type Bucket: BucketAccess<BucketStream>;

    fn install_and_spawn(
        &mut self,
        stream: S,
        bucket: &Self::Bucket,
        key: &FramedServerKey,
        idle_timeout: Duration,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> FramedMuxHandle;
}

// ── Inline keep-alive bucket for custom RuntimeCompletion runtimes ───────────

struct IdleQueue<C> {
    conns: VecDeque<(C, MonoTime)>,
    last_touched: u64,
}

impl<C> Default for IdleQueue<C> {
    fn default() -> Self {
        Self {
            conns: VecDeque::new(),
            last_touched: 0,
        }
    }
}

struct InlineKeepAliveBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    tcp_idle: HashMap<SocketAddr, IdleQueue<S>>,
    #[cfg(feature = "dot")]
    dot_idle: HashMap<FramedServerKey, IdleQueue<TlsStream<S>>>,
    #[cfg(feature = "doh")]
    doh_h1_idle: HashMap<DohServerKey, IdleQueue<IdleH1Conn<TlsStream<S>>>>,
    #[cfg(feature = "doh")]
    doh_h2_idle: HashMap<DohServerKey, IdleQueue<IdleInlineH2Conn<TlsStream<S>>>>,
    timeline: Option<Timeline>,
    touch_seq: u64,
}

impl<S> InlineKeepAliveBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    fn new() -> Self {
        Self {
            tcp_idle: HashMap::new(),
            #[cfg(feature = "dot")]
            dot_idle: HashMap::new(),
            #[cfg(feature = "doh")]
            doh_h1_idle: HashMap::new(),
            #[cfg(feature = "doh")]
            doh_h2_idle: HashMap::new(),
            timeline: None,
            touch_seq: 0,
        }
    }

    fn timeline(&mut self, instant: Instant) -> Timeline {
        *self.timeline.get_or_insert_with(|| Timeline::new(instant))
    }

    fn at_instant(&mut self, instant: Instant) -> MonoTime {
        self.timeline(instant).at(instant)
    }

    fn next_touch(&mut self) -> u64 {
        self.touch_seq = self.touch_seq.wrapping_add(1);
        self.touch_seq
    }
}

fn pop_fresh_idle<K, C>(
    map: &mut HashMap<K, IdleQueue<C>>,
    key: &K,
    now: MonoTime,
    idle_timeout: Duration,
    expired_out: &mut Vec<C>,
) -> Option<C>
where
    K: Eq + std::hash::Hash,
{
    let queue = map.get_mut(key)?;
    while let Some((conn, last_used)) = queue.conns.pop_back() {
        if now
            .checked_duration_since(last_used)
            .is_some_and(|age| age < idle_timeout)
        {
            return Some(conn);
        }
        expired_out.push(conn);
    }
    map.remove(key);
    None
}

#[allow(clippy::too_many_arguments)]
fn push_idle<K, C>(
    map: &mut HashMap<K, IdleQueue<C>>,
    key: K,
    conn: C,
    now: MonoTime,
    touch: u64,
    max_idle_per_key: usize,
    max_buckets: usize,
    evicted_out: &mut Vec<C>,
) where
    K: Eq + std::hash::Hash + Clone,
{
    if max_idle_per_key == 0 {
        evicted_out.push(conn);
        return;
    }
    if !map.contains_key(&key)
        && map.len() >= max_buckets.max(1)
        && let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, q)| q.last_touched)
            .map(|(k, _)| k.clone())
        && let Some(mut evicted_q) = map.remove(&oldest_key)
    {
        evicted_out.extend(evicted_q.conns.drain(..).map(|(c, _)| c));
    }
    let queue = map.entry(key).or_default();
    queue.last_touched = touch;
    while queue.conns.len() >= max_idle_per_key {
        if let Some((old, _)) = queue.conns.pop_front() {
            evicted_out.push(old);
        }
    }
    queue.conns.push_back((conn, now));
}

// ── Per-resolver DnsConnPool (Send + Sync + 'static) ─────────────────────────

#[cfg(feature = "tokio")]
type TokioBucketsMap = HashMap<tokio::runtime::Id, Arc<Mutex<RuntimeBucket<TokioStream>>>>;

/// Resolver-owned connection pool shared across lookups on [`DnsResolver`].
///
/// Always `Send + Sync + 'static`: holds runtime-isolated buckets for `Send`
/// transports and coordinates `!Send` `CompioRuntime` thread-local cleanup via
/// `resolver_id`, `closed`, and `shutdown`.
pub(crate) struct DnsConnPool {
    #[cfg(feature = "compio")]
    resolver_id: u64,
    #[cfg(feature = "compio")]
    closed: Arc<AtomicBool>,
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    shutdown: Arc<ShutdownSignal>,
    config: DnsPoolConfig,
    #[cfg(feature = "tokio")]
    tokio_buckets: Arc<Mutex<TokioBucketsMap>>,
    #[cfg(feature = "smol")]
    smol_bucket: Arc<Mutex<RuntimeBucket<SmolStream>>>,
    async_io_buckets: Mutex<HashMap<TypeId, Arc<Mutex<InlineKeepAliveBucket<AsyncIoTcpStream>>>>>,
}

impl DnsConnPool {
    /// Construct a fresh DNS connection pool with RFC-aligned default limits.
    pub(crate) fn new() -> Self {
        Self::with_config(DnsPoolConfig::default_config())
    }

    pub(crate) fn with_config(config: DnsPoolConfig) -> Self {
        Self {
            #[cfg(feature = "compio")]
            resolver_id: next_pool_id(),
            #[cfg(feature = "compio")]
            closed: Arc::new(AtomicBool::new(false)),
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
            shutdown: Arc::new(ShutdownSignal::new()),
            config,
            #[cfg(feature = "tokio")]
            tokio_buckets: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(feature = "smol")]
            smol_bucket: Arc::new(Mutex::new(RuntimeBucket::new())),
            async_io_buckets: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(feature = "tokio")]
    fn tokio_bucket(
        &self,
    ) -> Option<(
        tokio::runtime::Handle,
        Arc<Mutex<RuntimeBucket<TokioStream>>>,
    )> {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let rt_id = handle.id();
        let (bucket, is_new) = {
            let mut map = self.tokio_buckets.lock();
            if let Some(existing) = map.get(&rt_id) {
                (Arc::clone(existing), false)
            } else {
                let fresh = Arc::new(Mutex::new(RuntimeBucket::new()));
                map.insert(rt_id, Arc::clone(&fresh));
                (fresh, true)
            }
        };
        if is_new {
            // Spawn one lightweight sentinel on this Tokio runtime so when the
            // runtime drops (for example a `BlockingTokioClient` session), its
            // bucket is synchronously evicted and all idle sockets are closed.
            // Construct `TokioBucketSentinel` outside `async move` so it lives
            // in State 0 and runs `Drop` even if the spawned task is dropped
            // before its first poll.
            struct TokioBucketSentinel {
                weak_map: Weak<Mutex<TokioBucketsMap>>,
                rt_id: tokio::runtime::Id,
            }
            impl Drop for TokioBucketSentinel {
                fn drop(&mut self) {
                    let removed = self
                        .weak_map
                        .upgrade()
                        .and_then(|map| map.lock().remove(&self.rt_id));
                    drop(removed);
                }
            }
            let sentinel = TokioBucketSentinel {
                weak_map: Arc::downgrade(&self.tokio_buckets),
                rt_id,
            };
            let sub = sync::ShutdownSubscription::new(Arc::clone(&self.shutdown));
            handle.spawn(async move {
                let _sentinel = sentinel;
                std::future::poll_fn(|cx| {
                    if sub.poll_triggered(cx) {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await;
            });
        }
        Some((handle, bucket))
    }

    fn async_io_bucket<R: 'static>(&self) -> Arc<Mutex<InlineKeepAliveBucket<AsyncIoTcpStream>>> {
        let type_id = TypeId::of::<R>();
        let mut map = self.async_io_buckets.lock();
        Arc::clone(
            map.entry(type_id)
                .or_insert_with(|| Arc::new(Mutex::new(InlineKeepAliveBucket::new()))),
        )
    }
}

impl Drop for DnsConnPool {
    fn drop(&mut self) {
        #[cfg(feature = "compio")]
        self.closed.store(true, Ordering::Release);
        #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
        self.shutdown.trigger();
        #[cfg(feature = "tokio")]
        {
            let drained = std::mem::take(&mut *self.tokio_buckets.lock());
            drop(drained);
        }
        #[cfg(feature = "smol")]
        {
            let drained = std::mem::replace(&mut *self.smol_bucket.lock(), RuntimeBucket::new());
            drop(drained);
        }
        let drained_async_io = std::mem::take(&mut *self.async_io_buckets.lock());
        drop(drained_async_io);
    }
}

// ── Compio thread-local !Send pool ───────────────────────────────────────────

#[cfg(feature = "compio")]
struct CompioPoolEntry {
    resolver_id: u64,
    resolver_closed: Arc<AtomicBool>,
    runtime_waker: Waker,
    bucket: Rc<RefCell<RuntimeBucket<CompioStream>>>,
}

#[cfg(feature = "compio")]
thread_local! {
    static COMPIO_POOLS: RefCell<Vec<CompioPoolEntry>> = const { RefCell::new(Vec::new()) };
}

#[cfg(feature = "compio")]
fn compio_bucket(pool: &DnsConnPool) -> Option<Rc<RefCell<RuntimeBucket<CompioStream>>>> {
    let current_waker = compio_runtime::Runtime::try_with_current(|rt| rt.waker()).ok()?;
    let resolver_id = pool.resolver_id;

    let (bucket, is_new, pruned) = COMPIO_POOLS.with(|cell| {
        let mut entries = cell.borrow_mut();
        let mut pruned = Vec::new();
        let mut idx = 0;
        while idx < entries.len() {
            if entries[idx].resolver_closed.load(Ordering::Acquire) {
                pruned.push(entries.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        if let Some(found) = entries
            .iter()
            .find(|e| e.resolver_id == resolver_id && e.runtime_waker.will_wake(&current_waker))
        {
            return (Rc::clone(&found.bucket), false, pruned);
        }
        let fresh = Rc::new(RefCell::new(RuntimeBucket::new()));
        entries.push(CompioPoolEntry {
            resolver_id,
            resolver_closed: Arc::clone(&pool.closed),
            runtime_waker: current_waker.clone(),
            bucket: Rc::clone(&fresh),
        });
        (fresh, true, pruned)
    });
    drop(pruned);

    if is_new {
        // Spawn one lightweight sentinel on the current Compio runtime.
        // Because neither `CompioPoolEntry` nor this sentinel holds a
        // `compio_runtime::Runtime` clone, `Runtime::drop` clears the executor
        // synchronously and drops this sentinel on this exact thread, removing
        // all buckets and sockets belonging to this runtime immediately.
        // Construct `CompioBucketSentinel` outside `async move` so it lives in
        // State 0 and runs `Drop` even if the spawned task is dropped unpolled.
        struct CompioBucketSentinel {
            resolver_id: u64,
            runtime_waker: Waker,
        }
        impl Drop for CompioBucketSentinel {
            fn drop(&mut self) {
                let removed = COMPIO_POOLS
                    .try_with(|cell| {
                        let Ok(mut entries) = cell.try_borrow_mut() else {
                            return None;
                        };
                        let pos = entries.iter().position(|e| {
                            e.resolver_id == self.resolver_id
                                && e.runtime_waker.will_wake(&self.runtime_waker)
                        })?;
                        Some(entries.swap_remove(pos))
                    })
                    .ok()
                    .flatten();
                drop(removed);
            }
        }
        let sentinel = CompioBucketSentinel {
            resolver_id,
            runtime_waker: current_waker,
        };
        let sub = sync::ShutdownSubscription::new(Arc::clone(&pool.shutdown));
        compio_runtime::spawn(async move {
            let _sentinel = sentinel;
            std::future::poll_fn(|cx| {
                if sub.poll_triggered(cx) {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
        })
        .detach();
    }

    Some(bucket)
}

// ── Shared framed TCP/DoT helpers (deduplicated across Tokio/Smol/Compio) ───

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
enum FramedAcquire {
    UseHandle(FramedMuxHandle),
    WaitDial(Arc<DialSlot>),
    LeadDial(Arc<DialSlot>),
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn acquire_framed_from_bucket<BucketStream, B>(
    bucket: &B,
    key: &FramedServerKey,
    config: DnsPoolConfig,
) -> FramedAcquire
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    bucket.with_bucket(|b| {
        let touch = b.next_touch();
        b.ensure_framed_capacity(key, config.max_server_buckets);
        let entry = b.framed.entry(key.clone()).or_insert(FramedEntry {
            conn: None,
            dial: None,
            last_touched: touch,
        });
        entry.last_touched = touch;

        if let Some(handle) = &entry.conn {
            if handle.is_usable() {
                return FramedAcquire::UseHandle(handle.clone());
            }
            entry.conn = None;
        }
        if let Some(dial) = &entry.dial {
            return FramedAcquire::WaitDial(Arc::clone(dial));
        }
        //= references/rfc/rfc7766.txt#section-6.2.2
        //# To mitigate the risk of unintentional server overload, DNS clients
        //# MUST take care to minimize the number of concurrent TCP connections
        //# made to any individual server.  It is RECOMMENDED that for any given
        //# client/server interaction there SHOULD be no more than one connection
        //# for regular queries, one for zone transfers, and one for each
        //# protocol that is being used on top of TCP (for example, if the
        //# resolver was using TLS).
        let slot = Arc::new(DialSlot::new());
        entry.dial = Some(Arc::clone(&slot));
        FramedAcquire::LeadDial(slot)
    })
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn clear_framed_dial<BucketStream, B>(bucket: &B, key: &FramedServerKey, slot_id: u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    bucket.with_bucket(|b| {
        if let Some(entry) = b.framed.get_mut(key)
            && entry.dial.as_ref().is_some_and(|d| d.id() == slot_id)
        {
            entry.dial = None;
        }
    });
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn evict_framed_id<BucketStream, B>(bucket: &B, key: &FramedServerKey, conn_id: u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    bucket.with_bucket(|b| {
        if let Some(entry) = b.framed.get_mut(key)
            && entry.conn.as_ref().is_some_and(|c| c.id() == conn_id)
        {
            entry.conn = None;
        }
    });
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn install_framed_handle<BucketStream, B>(
    bucket: &B,
    key: &FramedServerKey,
    handle: FramedMuxHandle,
    config: DnsPoolConfig,
) where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    bucket.with_bucket(|b| {
        let touch = b.next_touch();
        b.ensure_framed_capacity(key, config.max_server_buckets);
        let entry = b.framed.entry(key.clone()).or_insert(FramedEntry {
            conn: None,
            dial: None,
            last_touched: touch,
        });
        entry.last_touched = touch;
        entry.conn = Some(handle);
    });
}

/// Execute one TCP or DoT exchange over a pooled [`RuntimeBucket`] across
/// `Send` (`TokioRuntime`, `SmolRuntime`, `FakeRuntime`) and `!Send`
/// (`CompioRuntime`, `FakeLocalRuntime`) runtimes.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
#[allow(clippy::too_many_arguments)]
async fn execute_pooled_framed<BucketStream, S, T, DialFn, DialFut, Spawner>(
    bucket: &Spawner::Bucket,
    key: FramedServerKey,
    query: FramedDnsQuery,
    idle_timeout: Duration,
    config: DnsPoolConfig,
    shutdown: &Arc<ShutdownSignal>,
    mut dial_fn: DialFn,
    mut spawner: Spawner,
) -> Result<Vec<u8>, DnsError>
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    DialFn: FnMut() -> DialFut,
    DialFut: Future<Output = Result<S, DnsError>>,
    Spawner: FramedMuxSpawner<BucketStream, S, T>,
{
    let mut retries: u8 = 0;

    loop {
        let (handle, reuse) = match acquire_framed_from_bucket(bucket, &key, config) {
            FramedAcquire::UseHandle(handle) => (handle, ConnReuse::Reused),
            FramedAcquire::WaitDial(slot) => match slot.wait().await {
                DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                #[cfg(feature = "doh")]
                DialOutcome::NegotiatedHttp1 => continue,
                DialOutcome::Failed(err) => return Err(err),
            },
            FramedAcquire::LeadDial(slot) => {
                let clear_bucket = bucket.clone_access();
                let clear_key = key.clone();
                let guard = DialLeaderGuard::new(slot, move |slot_id| {
                    clear_framed_dial(&clear_bucket, &clear_key, slot_id);
                });

                let stream = match dial_fn().await {
                    Ok(stream) => stream,
                    Err(err) => {
                        guard.complete(DialOutcome::Failed(err.clone()));
                        return Err(err);
                    }
                };

                let handle = spawner.install_and_spawn(
                    stream,
                    bucket,
                    &key,
                    idle_timeout,
                    config,
                    Arc::clone(shutdown),
                );
                guard.complete(DialOutcome::Ready);
                (handle, ConnReuse::Fresh)
            }
        };

        match handle.send_query(query.clone(), reuse).await {
            FramedSendOutcome::Reply(reply) => return Ok(reply),
            FramedSendOutcome::Failed { error, retry } => {
                evict_framed_id(bucket, &key, handle.id());
                if retry == RetryDisposition::Retryable {
                    if retries == 0 {
                        retries = 1;
                        continue;
                    }
                    if retries == 1 {
                        // Second retry-eligible close (e.g. stale idle close
                        // followed by a legacy close-after-one server closing
                        // after answering a pipelined sibling): run one
                        // dedicated unpooled exchange so concurrent callers
                        // against close-after-one servers never starve each other.
                        let mut stream = dial_fn().await?;
                        return framed_dns_exchange(&mut stream, &query).await;
                    }
                }
                return Err(error);
            }
        }
    }
}

// ── Shared DoH pooled orchestration (Tokio, Smol, Compio) ───────────────────

#[cfg(any(
    feature = "doh",
    all(
        feature = "doh3",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
fn validate_doh_query_packet_len(packet: &[u8]) -> Result<(), DnsError> {
    if packet.len() > MAX_DOH_RESPONSE_BYTES {
        return Err(DnsError::Wire(crate::dns::DnsWireKind::MessageTooLarge {
            len: packet.len(),
            max: MAX_DOH_RESPONSE_BYTES,
        }));
    }
    Ok(())
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
enum DohAcquire<S, T: DnsTransport>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    UseH2(PooledH2Handle, ActiveStreamGuard<T>),
    UseIdleH1(IdleH1Conn<TlsStream<S>>),
    WaitDial(Arc<DialSlot>),
    LeadDial(Arc<DialSlot>),
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn acquire_doh_from_bucket<S, T, B>(
    bucket: &B,
    key: &DohServerKey,
    config: DnsPoolConfig,
    dial_wait: DialWaitPolicy,
    idle_h1: IdleH1Policy,
) -> DohAcquire<S, T>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<S>,
{
    let mut expired = Vec::new();
    let mut evicted_entry = None;
    let mut evicted_h2 = None;
    let mut driver_waker = None;
    let decision = bucket.with_bucket(|b| {
        let now = b.at_instant(T::now());
        let touch = b.next_touch();
        evicted_entry = b.ensure_doh_capacity(key, config.max_server_buckets);
        let entry = b.doh.entry(key.clone()).or_default();
        entry.last_touched = touch;

        if let Some(h2) = &entry.h2 {
            if !h2.is_usable() {
                evicted_h2 = entry.h2.take();
            } else if let Some((guard, waker)) =
                h2.try_acquire_stream::<T>(config.max_in_flight_per_conn)
            {
                driver_waker = waker;
                return DohAcquire::UseH2(h2.clone(), guard);
            }
        }
        if idle_h1 == IdleH1Policy::AllowIdle {
            while let Some(h1) = entry.h1_idle.pop_back() {
                if !h1.is_expired(now, config.encrypted_idle_timeout) {
                    return DohAcquire::UseIdleH1(h1);
                }
                expired.push(h1);
            }
        }
        if dial_wait == DialWaitPolicy::WaitForInFlightDial
            && let Some(dial) = &entry.dial
        {
            return DohAcquire::WaitDial(Arc::clone(dial));
        }
        let slot = Arc::new(DialSlot::new());
        if entry.dial.is_none() {
            entry.dial = Some(Arc::clone(&slot));
        }
        DohAcquire::LeadDial(slot)
    });
    drop(expired);
    drop(evicted_h2);
    drop(evicted_entry);
    if let Some(waker) = driver_waker {
        waker.wake();
    }
    decision
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
fn park_idle_h1<S, T, B>(
    bucket: &B,
    key: &DohServerKey,
    mut h1: IdleH1Conn<TlsStream<S>>,
    config: DnsPoolConfig,
) where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<S>,
{
    if config.max_idle_per_key == 0 {
        drop(h1);
        return;
    }
    let mut evicted = Vec::new();
    let mut evicted_entry = None;
    bucket.with_bucket(|b| {
        let now = b.at_instant(T::now());
        h1.touch(now);
        let touch = b.next_touch();
        evicted_entry = b.ensure_doh_capacity(key, config.max_server_buckets);
        let entry = b.doh.entry(key.clone()).or_default();
        entry.last_touched = touch;
        while entry.h1_idle.len() >= config.max_idle_per_key {
            if let Some(old) = entry.h1_idle.pop_front() {
                evicted.push(old);
            }
        }
        entry.h1_idle.push_back(h1);
    });
    drop(evicted);
    drop(evicted_entry);
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn evict_h2_id<S, B>(bucket: &B, key: &DohServerKey, conn_id: u64)
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<S>,
{
    let mut evicted_h2 = None;
    bucket.with_bucket(|b| {
        if let Some(entry) = b.doh.get_mut(key)
            && entry.h2.as_ref().is_some_and(|h| h.id() == conn_id)
        {
            evicted_h2 = entry.h2.take();
        }
    });
    drop(evicted_h2);
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn install_h2_handle<S, B>(
    bucket: &B,
    key: &DohServerKey,
    h2: PooledH2Handle,
    config: DnsPoolConfig,
) where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<S>,
{
    let mut evicted_entry = None;
    let mut replaced_h2 = None;
    bucket.with_bucket(|b| {
        let touch = b.next_touch();
        evicted_entry = b.ensure_doh_capacity(key, config.max_server_buckets);
        let entry = b.doh.entry(key.clone()).or_default();
        entry.last_touched = touch;
        replaced_h2 = entry.h2.replace(h2);
    });
    drop(replaced_h2);
    drop(evicted_entry);
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn clear_doh_dial<S, B>(bucket: &B, key: &DohServerKey, slot_id: u64)
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<S>,
{
    bucket.with_bucket(|b| {
        if let Some(entry) = b.doh.get_mut(key)
            && entry.dial.as_ref().is_some_and(|d| d.id() == slot_id)
        {
            entry.dial = None;
        }
    });
}

/// Runtime-specific HTTP/2 handshake, bucket installation, and background
/// driver spawner used by [`execute_pooled_doh`].
///
/// Implementations MUST install the resulting [`PooledH2Handle`] into `bucket`
/// BEFORE spawning the background driver so immediate driver exit cannot race
/// ahead of handle insertion.
#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
trait DohH2Spawner<T: DnsTransport> {
    type Bucket: BucketAccess<T::TcpStream>;

    fn handshake_install_and_spawn(
        &self,
        tls_stream: TlsStream<T::TcpStream>,
        bucket: &Self::Bucket,
        key: &DohServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> impl Future<Output = Result<(PooledH2Handle, ActiveStreamGuard<T>), DnsError>>;
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
#[allow(clippy::too_many_arguments)]
async fn execute_pooled_doh<T, Spawner>(
    bucket: &Spawner::Bucket,
    server_addr: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
    config: DnsPoolConfig,
    shutdown: &Arc<ShutdownSignal>,
    spawner: Spawner,
) -> Result<DohExchangeReply, DnsError>
where
    T: DnsTransport,
    Spawner: DohH2Spawner<T>,
{
    validate_doh_query_packet_len(packet)?;

    let key = DohServerKey::from_endpoint(server_addr, endpoint);
    let mut retried = false;
    let mut dial_wait = DialWaitPolicy::WaitForInFlightDial;

    loop {
        let idle_h1 = if retried {
            IdleH1Policy::DialFresh
        } else {
            IdleH1Policy::AllowIdle
        };
        match acquire_doh_from_bucket::<_, T, _>(bucket, &key, config, dial_wait, idle_h1) {
            DohAcquire::UseH2(h2, active_guard) => {
                match send_doh_h2_request_with_guard::<T>(
                    &h2,
                    active_guard,
                    endpoint,
                    packet,
                    ConnReuse::Reused,
                )
                .await
                {
                    DohSendOutcome::Reply(reply) => return Ok(reply),
                    DohSendOutcome::Failed {
                        error,
                        retry,
                        h2_conn,
                    } => {
                        if h2_conn == H2ConnAction::Evict {
                            evict_h2_id(bucket, &key, h2.id());
                        }
                        if retry == RetryDisposition::Retryable && !retried {
                            retried = true;
                            dial_wait = DialWaitPolicy::WaitForInFlightDial;
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
            DohAcquire::UseIdleH1(h1) => {
                match execute_doh_h1_reusable::<_, T>(h1, endpoint, packet, ConnReuse::Reused).await
                {
                    DohSendOutcome::Reply((reply, keep)) => {
                        if let Some(idle) = keep {
                            park_idle_h1::<_, T, _>(bucket, &key, idle, config);
                        }
                        return Ok(reply);
                    }
                    DohSendOutcome::Failed { error, retry, .. } => {
                        if retry == RetryDisposition::Retryable && !retried {
                            retried = true;
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
            DohAcquire::WaitDial(slot) => match slot.wait().await {
                DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                DialOutcome::NegotiatedHttp1 => {
                    dial_wait = DialWaitPolicy::BypassInFlightDial;
                    continue;
                }
                DialOutcome::Failed(err) => return Err(err),
            },
            DohAcquire::LeadDial(slot) => {
                let clear_bucket = bucket.clone_access();
                let clear_key = key.clone();
                let guard = DialLeaderGuard::new(slot, move |slot_id| {
                    clear_doh_dial(&clear_bucket, &clear_key, slot_id);
                });

                let tls_stream = match connect_dns_tls::<T>(
                    server_addr,
                    endpoint.tls_server_name.to_pki_server_name(),
                    tls_config.doh_client_config(),
                )
                .await
                {
                    Ok(stream) => stream,
                    Err(err) => {
                        guard.complete(DialOutcome::Failed(err.clone()));
                        return Err(err);
                    }
                };

                let version = match verify_doh_alpn(tls_stream.tls_connection().alpn_protocol()) {
                    Ok(v) => v,
                    Err(err) => {
                        guard.complete(DialOutcome::Failed(err.clone()));
                        return Err(err);
                    }
                };

                match version {
                    DohHttpVersion::Http2 => {
                        let (h2, active_guard) = match spawner
                            .handshake_install_and_spawn(
                                tls_stream,
                                bucket,
                                &key,
                                config,
                                Arc::clone(shutdown),
                            )
                            .await
                        {
                            Ok(pair) => pair,
                            Err(err) => {
                                guard.complete(DialOutcome::Failed(err.clone()));
                                return Err(err);
                            }
                        };

                        guard.complete(DialOutcome::Ready);

                        match send_doh_h2_request_with_guard::<T>(
                            &h2,
                            active_guard,
                            endpoint,
                            packet,
                            ConnReuse::Fresh,
                        )
                        .await
                        {
                            DohSendOutcome::Reply(reply) => return Ok(reply),
                            DohSendOutcome::Failed {
                                error,
                                retry,
                                h2_conn,
                            } => {
                                if h2_conn == H2ConnAction::Evict {
                                    evict_h2_id(bucket, &key, h2.id());
                                }
                                if retry == RetryDisposition::Retryable && !retried {
                                    retried = true;
                                    dial_wait = DialWaitPolicy::WaitForInFlightDial;
                                    continue;
                                }
                                return Err(error);
                            }
                        }
                    }
                    DohHttpVersion::Http1 => {
                        guard.complete(DialOutcome::NegotiatedHttp1);
                        let timeline = bucket.with_bucket(|b| b.timeline(T::now()));
                        let h1 = handshake_h1_conn::<_, T>(tls_stream, timeline).await?;
                        let (reply, keep) = match execute_doh_h1_reusable::<_, T>(
                            h1,
                            endpoint,
                            packet,
                            ConnReuse::Fresh,
                        )
                        .await
                        {
                            DohSendOutcome::Reply(res) => res,
                            DohSendOutcome::Failed { error, .. } => return Err(error),
                        };
                        if let Some(idle) = keep {
                            park_idle_h1::<_, T, _>(bucket, &key, idle, config);
                        }
                        return Ok(reply);
                    }
                }
            }
        }
    }
}

// ── Per-runtime Spawner adapters & public-internal entrypoints ───────────────

#[cfg(feature = "tokio")]
struct TokioFramedSpawner(tokio::runtime::Handle);

#[cfg(feature = "tokio")]
impl<S> FramedMuxSpawner<TokioStream, S, super::transport::TokioTransport> for TokioFramedSpawner
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    type Bucket = Arc<Mutex<RuntimeBucket<TokioStream>>>;

    fn install_and_spawn(
        &mut self,
        stream: S,
        bucket: &Self::Bucket,
        key: &FramedServerKey,
        idle_timeout: Duration,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> FramedMuxHandle {
        let evict_bucket = Arc::clone(bucket);
        let evict_key = key.clone();
        let (handle, driver) = new_framed_mux::<S, super::transport::TokioTransport, _>(
            stream,
            idle_timeout,
            config.max_in_flight_per_conn,
            shutdown,
            move |conn_id| evict_framed_id(&evict_bucket, &evict_key, conn_id),
        );
        install_framed_handle(bucket, key, handle.clone(), config);
        self.0.spawn(driver.run());
        handle
    }
}

#[cfg(all(feature = "tokio", feature = "doh"))]
struct TokioDohSpawner(tokio::runtime::Handle);

#[cfg(all(feature = "tokio", feature = "doh"))]
impl DohH2Spawner<super::transport::TokioTransport> for TokioDohSpawner {
    type Bucket = Arc<Mutex<RuntimeBucket<TokioStream>>>;

    async fn handshake_install_and_spawn(
        &self,
        tls_stream: TlsStream<TokioStream>,
        bucket: &Self::Bucket,
        key: &DohServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> Result<
        (
            PooledH2Handle,
            ActiveStreamGuard<super::transport::TokioTransport>,
        ),
        DnsError,
    > {
        let evict_bucket = Arc::clone(bucket);
        let evict_key = key.clone();
        let (h2, driver) = handshake_pooled_h2::<_, super::transport::TokioTransport, _>(
            tls_stream,
            config.encrypted_idle_timeout,
            shutdown,
            move |conn_id| evict_h2_id(&evict_bucket, &evict_key, conn_id),
        )
        .await?;
        let active = h2.enter_initial_stream::<super::transport::TokioTransport>();
        install_h2_handle(bucket, key, h2.clone(), config);
        self.0.spawn(driver);
        Ok((h2, active))
    }
}

#[cfg(feature = "tokio")]
pub(super) async fn tokio_tcp_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let Some((handle, bucket)) = pool.tokio_bucket() else {
        return super::transport::TokioTransport::tcp_exchange(server, query).await;
    };
    let key = FramedServerKey {
        addr: server,
        tls_server_name: None,
    };
    execute_pooled_framed::<TokioStream, TokioStream, super::transport::TokioTransport, _, _, _>(
        &bucket,
        key,
        query,
        pool.config.tcp_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move {
            super::transport::TokioTransport::tcp_connect(server)
                .await
                .map_err(map_connect_error)
        },
        TokioFramedSpawner(handle),
    )
    .await
}

#[cfg(all(feature = "tokio", feature = "dot"))]
pub(super) async fn tokio_dot_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_dot_port(server)?;
    let query = FramedDnsQuery::encode(packet)?;
    let Some((handle, bucket)) = pool.tokio_bucket() else {
        return super::dot::exchange_dot::<super::transport::TokioTransport>(
            server,
            tls_server_name,
            packet,
            tls_config,
        )
        .await;
    };
    let key = FramedServerKey {
        addr: server,
        tls_server_name: Some(Arc::from(tls_server_name.as_str())),
    };
    execute_pooled_framed::<
        TokioStream,
        TlsStream<TokioStream>,
        super::transport::TokioTransport,
        _,
        _,
        _,
    >(
        &bucket,
        key,
        query,
        pool.config.encrypted_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move {
            let stream = connect_dns_tls::<super::transport::TokioTransport>(
                server,
                tls_server_name.to_pki_server_name(),
                tls_config.dot_client_config(),
            )
            .await?;
            verify_dot_alpn(stream.tls_connection().alpn_protocol())?;
            Ok(stream)
        },
        TokioFramedSpawner(handle),
    )
    .await
}

#[cfg(all(feature = "tokio", feature = "doh"))]
pub(super) async fn tokio_doh_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;
    let Some((handle, bucket)) = pool.tokio_bucket() else {
        return super::doh::exchange_doh::<super::transport::TokioTransport>(
            server, endpoint, packet, tls_config,
        )
        .await;
    };
    execute_pooled_doh::<super::transport::TokioTransport, _>(
        &bucket,
        server,
        endpoint,
        packet,
        tls_config,
        pool.config,
        &pool.shutdown,
        TokioDohSpawner(handle),
    )
    .await
}

#[cfg(all(feature = "tokio", any(feature = "doq", feature = "doh3")))]
struct TokioQuicSpawner(tokio::runtime::Handle);

#[cfg(all(feature = "tokio", feature = "doq"))]
impl QuicMuxSpawner<TokioStream, super::transport::TokioTransport, DoqServerKey>
    for TokioQuicSpawner
{
    type Bucket = Arc<Mutex<RuntimeBucket<TokioStream>>>;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::TokioTransport>,
        bucket: &Self::Bucket,
        key: &DoqServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> DoqMuxHandle {
        let (handle, driver) =
            create_and_install_doq_mux(established, bucket, key, config, shutdown);
        self.0.spawn(driver.run());
        handle
    }
}

#[cfg(all(feature = "tokio", feature = "doq"))]
pub(super) async fn tokio_doq_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_doq_port(server)?;
    let framed = Bytes::from(encode_doq_query_frame(packet)?);
    let Some((handle, bucket)) = pool.tokio_bucket() else {
        return super::doq::exchange_doq_framed::<super::transport::TokioTransport>(
            server,
            tls_server_name,
            framed,
            tls_config,
        )
        .await;
    };
    execute_pooled_doq::<TokioStream, super::transport::TokioTransport, _>(
        &bucket,
        DoqPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        framed,
        pool.config,
        &pool.shutdown,
        TokioQuicSpawner(handle),
    )
    .await
}

#[cfg(all(feature = "tokio", feature = "doh3"))]
impl QuicMuxSpawner<TokioStream, super::transport::TokioTransport, Doh3ServerKey>
    for TokioQuicSpawner
{
    type Bucket = Arc<Mutex<RuntimeBucket<TokioStream>>>;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::TokioTransport>,
        bucket: &Self::Bucket,
        key: &Doh3ServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> Doh3MuxHandle {
        let (handle, driver) =
            create_and_install_doh3_mux(established, bucket, key, config, shutdown);
        self.0.spawn(driver.run());
        handle
    }
}

#[cfg(all(feature = "tokio", feature = "doh3"))]
pub(super) async fn tokio_doh3_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &Arc<ValidatedDohEndpoint>,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;
    let Some((handle, bucket)) = pool.tokio_bucket() else {
        return super::doh3::exchange_doh3::<super::transport::TokioTransport>(
            server, endpoint, packet, tls_config,
        )
        .await;
    };
    execute_pooled_doh3::<TokioStream, super::transport::TokioTransport, _>(
        &bucket,
        Doh3PoolTarget {
            server,
            endpoint,
            tls_config,
        },
        Bytes::copy_from_slice(packet),
        pool.config,
        &pool.shutdown,
        TokioQuicSpawner(handle),
    )
    .await
}

#[cfg(feature = "smol")]
struct SmolFramedSpawner;

#[cfg(feature = "smol")]
impl<S> FramedMuxSpawner<SmolStream, S, super::transport::SmolTransport> for SmolFramedSpawner
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    type Bucket = Arc<Mutex<RuntimeBucket<SmolStream>>>;

    fn install_and_spawn(
        &mut self,
        stream: S,
        bucket: &Self::Bucket,
        key: &FramedServerKey,
        idle_timeout: Duration,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> FramedMuxHandle {
        let evict_bucket = Arc::clone(bucket);
        let evict_key = key.clone();
        let (handle, driver) = new_framed_mux::<S, super::transport::SmolTransport, _>(
            stream,
            idle_timeout,
            config.max_in_flight_per_conn,
            shutdown,
            move |conn_id| evict_framed_id(&evict_bucket, &evict_key, conn_id),
        );
        install_framed_handle(bucket, key, handle.clone(), config);
        smol::spawn(driver.run()).detach();
        handle
    }
}

#[cfg(all(feature = "smol", feature = "doh"))]
struct SmolDohSpawner;

#[cfg(all(feature = "smol", feature = "doh"))]
impl DohH2Spawner<super::transport::SmolTransport> for SmolDohSpawner {
    type Bucket = Arc<Mutex<RuntimeBucket<SmolStream>>>;

    async fn handshake_install_and_spawn(
        &self,
        tls_stream: TlsStream<SmolStream>,
        bucket: &Self::Bucket,
        key: &DohServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> Result<
        (
            PooledH2Handle,
            ActiveStreamGuard<super::transport::SmolTransport>,
        ),
        DnsError,
    > {
        let evict_bucket = Arc::clone(bucket);
        let evict_key = key.clone();
        let (h2, driver) = handshake_pooled_h2::<_, super::transport::SmolTransport, _>(
            tls_stream,
            config.encrypted_idle_timeout,
            shutdown,
            move |conn_id| evict_h2_id(&evict_bucket, &evict_key, conn_id),
        )
        .await?;
        let active = h2.enter_initial_stream::<super::transport::SmolTransport>();
        install_h2_handle(bucket, key, h2.clone(), config);
        smol::spawn(driver).detach();
        Ok((h2, active))
    }
}

#[cfg(feature = "smol")]
pub(super) async fn smol_tcp_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let key = FramedServerKey {
        addr: server,
        tls_server_name: None,
    };
    execute_pooled_framed::<SmolStream, SmolStream, super::transport::SmolTransport, _, _, _>(
        &pool.smol_bucket,
        key,
        query,
        pool.config.tcp_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move {
            super::transport::SmolTransport::tcp_connect(server)
                .await
                .map_err(map_connect_error)
        },
        SmolFramedSpawner,
    )
    .await
}

#[cfg(all(feature = "smol", feature = "dot"))]
pub(super) async fn smol_dot_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_dot_port(server)?;
    let query = FramedDnsQuery::encode(packet)?;
    let key = FramedServerKey {
        addr: server,
        tls_server_name: Some(Arc::from(tls_server_name.as_str())),
    };
    execute_pooled_framed::<
        SmolStream,
        TlsStream<SmolStream>,
        super::transport::SmolTransport,
        _,
        _,
        _,
    >(
        &pool.smol_bucket,
        key,
        query,
        pool.config.encrypted_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move {
            let stream = connect_dns_tls::<super::transport::SmolTransport>(
                server,
                tls_server_name.to_pki_server_name(),
                tls_config.dot_client_config(),
            )
            .await?;
            verify_dot_alpn(stream.tls_connection().alpn_protocol())?;
            Ok(stream)
        },
        SmolFramedSpawner,
    )
    .await
}

#[cfg(all(feature = "smol", feature = "doh"))]
pub(super) async fn smol_doh_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;
    execute_pooled_doh::<super::transport::SmolTransport, _>(
        &pool.smol_bucket,
        server,
        endpoint,
        packet,
        tls_config,
        pool.config,
        &pool.shutdown,
        SmolDohSpawner,
    )
    .await
}

#[cfg(all(feature = "smol", any(feature = "doq", feature = "doh3")))]
struct SmolQuicSpawner;

#[cfg(all(feature = "smol", feature = "doq"))]
impl QuicMuxSpawner<SmolStream, super::transport::SmolTransport, DoqServerKey> for SmolQuicSpawner {
    type Bucket = Arc<Mutex<RuntimeBucket<SmolStream>>>;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::SmolTransport>,
        bucket: &Self::Bucket,
        key: &DoqServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> DoqMuxHandle {
        let (handle, driver) =
            create_and_install_doq_mux(established, bucket, key, config, shutdown);
        smol::spawn(driver.run()).detach();
        handle
    }
}

#[cfg(all(feature = "smol", feature = "doq"))]
pub(super) async fn smol_doq_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_doq_port(server)?;
    let framed = Bytes::from(encode_doq_query_frame(packet)?);
    execute_pooled_doq::<SmolStream, super::transport::SmolTransport, _>(
        &pool.smol_bucket,
        DoqPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        framed,
        pool.config,
        &pool.shutdown,
        SmolQuicSpawner,
    )
    .await
}

#[cfg(all(feature = "smol", feature = "doh3"))]
impl QuicMuxSpawner<SmolStream, super::transport::SmolTransport, Doh3ServerKey>
    for SmolQuicSpawner
{
    type Bucket = Arc<Mutex<RuntimeBucket<SmolStream>>>;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::SmolTransport>,
        bucket: &Self::Bucket,
        key: &Doh3ServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> Doh3MuxHandle {
        let (handle, driver) =
            create_and_install_doh3_mux(established, bucket, key, config, shutdown);
        smol::spawn(driver.run()).detach();
        handle
    }
}

#[cfg(all(feature = "smol", feature = "doh3"))]
pub(super) async fn smol_doh3_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &Arc<ValidatedDohEndpoint>,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;
    execute_pooled_doh3::<SmolStream, super::transport::SmolTransport, _>(
        &pool.smol_bucket,
        Doh3PoolTarget {
            server,
            endpoint,
            tls_config,
        },
        Bytes::copy_from_slice(packet),
        pool.config,
        &pool.shutdown,
        SmolQuicSpawner,
    )
    .await
}

#[cfg(feature = "compio")]
struct CompioFramedSpawner;

#[cfg(feature = "compio")]
impl<S> FramedMuxSpawner<CompioStream, S, super::transport::CompioTransport> for CompioFramedSpawner
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    type Bucket = Rc<RefCell<RuntimeBucket<CompioStream>>>;

    fn install_and_spawn(
        &mut self,
        stream: S,
        bucket: &Self::Bucket,
        key: &FramedServerKey,
        idle_timeout: Duration,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> FramedMuxHandle {
        let evict_bucket = Rc::clone(bucket);
        let evict_key = key.clone();
        let (handle, driver) = new_framed_mux::<S, super::transport::CompioTransport, _>(
            stream,
            idle_timeout,
            config.max_in_flight_per_conn,
            shutdown,
            move |conn_id| evict_framed_id(&evict_bucket, &evict_key, conn_id),
        );
        install_framed_handle(bucket, key, handle.clone(), config);
        compio_runtime::spawn(driver.run()).detach();
        handle
    }
}

#[cfg(all(feature = "compio", feature = "doh"))]
struct CompioDohSpawner;

#[cfg(all(feature = "compio", feature = "doh"))]
impl DohH2Spawner<super::transport::CompioTransport> for CompioDohSpawner {
    type Bucket = Rc<RefCell<RuntimeBucket<CompioStream>>>;

    async fn handshake_install_and_spawn(
        &self,
        tls_stream: TlsStream<CompioStream>,
        bucket: &Self::Bucket,
        key: &DohServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> Result<
        (
            PooledH2Handle,
            ActiveStreamGuard<super::transport::CompioTransport>,
        ),
        DnsError,
    > {
        let evict_bucket = Rc::clone(bucket);
        let evict_key = key.clone();
        let (h2, driver) = handshake_pooled_h2::<_, super::transport::CompioTransport, _>(
            tls_stream,
            config.encrypted_idle_timeout,
            shutdown,
            move |conn_id| evict_h2_id(&evict_bucket, &evict_key, conn_id),
        )
        .await?;
        let active = h2.enter_initial_stream::<super::transport::CompioTransport>();
        install_h2_handle(bucket, key, h2.clone(), config);
        compio_runtime::spawn(driver).detach();
        Ok((h2, active))
    }
}

#[cfg(feature = "compio")]
pub(super) async fn compio_tcp_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let Some(bucket) = compio_bucket(pool) else {
        return super::transport::CompioTransport::tcp_exchange(server, query).await;
    };
    let key = FramedServerKey {
        addr: server,
        tls_server_name: None,
    };
    execute_pooled_framed::<CompioStream, CompioStream, super::transport::CompioTransport, _, _, _>(
        &bucket,
        key,
        query,
        pool.config.tcp_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move {
            super::transport::CompioTransport::tcp_connect(server)
                .await
                .map_err(map_connect_error)
        },
        CompioFramedSpawner,
    )
    .await
}

#[cfg(all(feature = "compio", feature = "dot"))]
pub(super) async fn compio_dot_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_dot_port(server)?;
    let query = FramedDnsQuery::encode(packet)?;
    let Some(bucket) = compio_bucket(pool) else {
        return super::dot::exchange_dot::<super::transport::CompioTransport>(
            server,
            tls_server_name,
            packet,
            tls_config,
        )
        .await;
    };
    let key = FramedServerKey {
        addr: server,
        tls_server_name: Some(Arc::from(tls_server_name.as_str())),
    };
    execute_pooled_framed::<
        CompioStream,
        TlsStream<CompioStream>,
        super::transport::CompioTransport,
        _,
        _,
        _,
    >(
        &bucket,
        key,
        query,
        pool.config.encrypted_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move {
            let stream = connect_dns_tls::<super::transport::CompioTransport>(
                server,
                tls_server_name.to_pki_server_name(),
                tls_config.dot_client_config(),
            )
            .await?;
            verify_dot_alpn(stream.tls_connection().alpn_protocol())?;
            Ok(stream)
        },
        CompioFramedSpawner,
    )
    .await
}

#[cfg(all(feature = "compio", feature = "doh"))]
pub(super) async fn compio_doh_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;
    let Some(bucket) = compio_bucket(pool) else {
        return super::doh::exchange_doh::<super::transport::CompioTransport>(
            server, endpoint, packet, tls_config,
        )
        .await;
    };
    execute_pooled_doh::<super::transport::CompioTransport, _>(
        &bucket,
        server,
        endpoint,
        packet,
        tls_config,
        pool.config,
        &pool.shutdown,
        CompioDohSpawner,
    )
    .await
}

#[cfg(all(feature = "compio", any(feature = "doq", feature = "doh3")))]
struct CompioQuicSpawner;

#[cfg(all(feature = "compio", feature = "doq"))]
impl QuicMuxSpawner<CompioStream, super::transport::CompioTransport, DoqServerKey>
    for CompioQuicSpawner
{
    type Bucket = Rc<RefCell<RuntimeBucket<CompioStream>>>;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::CompioTransport>,
        bucket: &Self::Bucket,
        key: &DoqServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> DoqMuxHandle {
        let (handle, driver) =
            create_and_install_doq_mux(established, bucket, key, config, shutdown);
        compio_runtime::spawn(driver.run()).detach();
        handle
    }
}

#[cfg(all(feature = "compio", feature = "doq"))]
pub(super) async fn compio_doq_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_doq_port(server)?;
    let framed = Bytes::from(encode_doq_query_frame(packet)?);
    let Some(bucket) = compio_bucket(pool) else {
        return super::doq::exchange_doq_framed::<super::transport::CompioTransport>(
            server,
            tls_server_name,
            framed,
            tls_config,
        )
        .await;
    };
    execute_pooled_doq::<CompioStream, super::transport::CompioTransport, _>(
        &bucket,
        DoqPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        framed,
        pool.config,
        &pool.shutdown,
        CompioQuicSpawner,
    )
    .await
}

#[cfg(all(feature = "compio", feature = "doh3"))]
impl QuicMuxSpawner<CompioStream, super::transport::CompioTransport, Doh3ServerKey>
    for CompioQuicSpawner
{
    type Bucket = Rc<RefCell<RuntimeBucket<CompioStream>>>;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::CompioTransport>,
        bucket: &Self::Bucket,
        key: &Doh3ServerKey,
        config: DnsPoolConfig,
        shutdown: Arc<ShutdownSignal>,
    ) -> Doh3MuxHandle {
        let (handle, driver) =
            create_and_install_doh3_mux(established, bucket, key, config, shutdown);
        compio_runtime::spawn(driver.run()).detach();
        handle
    }
}

#[cfg(all(feature = "compio", feature = "doh3"))]
pub(super) async fn compio_doh3_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &Arc<ValidatedDohEndpoint>,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;
    let Some(bucket) = compio_bucket(pool) else {
        return super::doh3::exchange_doh3::<super::transport::CompioTransport>(
            server, endpoint, packet, tls_config,
        )
        .await;
    };
    execute_pooled_doh3::<CompioStream, super::transport::CompioTransport, _>(
        &bucket,
        Doh3PoolTarget {
            server,
            endpoint,
            tls_config,
        },
        Bytes::copy_from_slice(packet),
        pool.config,
        &pool.shutdown,
        CompioQuicSpawner,
    )
    .await
}

// ── Inline keep-alive reuse for AsyncIoTransport<R> (zero detached tasks) ────

/// I/O error kinds that indicate a reused pooled connection was closed or
/// disrupted by the peer/network and is safe to replace with a fresh dial.
///
/// Explicitly excludes permanent/local errors (`PermissionDenied`,
/// `InvalidInput`), post-handshake TLS errors surfaced as `InvalidData`, and
/// socket `TimedOut` (which must not silently double an attempt timeout).
pub(super) fn is_retryable_reused_io_kind(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::WriteZero
    )
}

pub(super) fn is_reused_framed_close(err: &DnsError) -> bool {
    match err {
        DnsError::UnexpectedEof => true,
        DnsError::Io { kind, .. } => is_retryable_reused_io_kind(*kind),
        _ => false,
    }
}

/// Returns `true` when `reply` carries at least a 2-octet DNS Message ID that
/// matches `query`'s encoded Message ID. Truncated or mismatched responses
/// indicate a desynchronized peer stream that must be dropped rather than
/// returned to the idle pool (while still delivering `reply` to
/// `ExchangeMachine` for exact diagnostic classification).
fn reply_matches_query_txid(query: &FramedDnsQuery, reply: &[u8]) -> bool {
    reply.len() >= 2
        && query
            .as_bytes()
            .get(TCP_LENGTH_PREFIX_LEN..TCP_LENGTH_PREFIX_LEN + 2)
            == Some(&reply[..2])
}

pub(super) async fn async_io_tcp_exchange<R: crate::runtime::RuntimeCompletion>(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let bucket = pool.async_io_bucket::<R>();
    let mut retried = false;

    loop {
        let reused = if retried {
            None
        } else {
            let mut expired = Vec::new();
            let popped = {
                let mut b = bucket.lock();
                let now = b.at_instant(R::now());
                pop_fresh_idle(
                    &mut b.tcp_idle,
                    &server,
                    now,
                    pool.config.tcp_idle_timeout,
                    &mut expired,
                )
            };
            drop(expired);
            popped
        };

        let (mut stream, reuse) = match reused {
            Some(stream) => (stream, ConnReuse::Reused),
            None => (
                super::transport::AsyncIoTransport::<R>::tcp_connect(server)
                    .await
                    .map_err(map_connect_error)?,
                ConnReuse::Fresh,
            ),
        };

        match framed_dns_exchange(&mut stream, &query).await {
            Ok(reply) => {
                if reply_matches_query_txid(&query, &reply) {
                    let mut evicted = Vec::new();
                    {
                        let mut b = bucket.lock();
                        let now = b.at_instant(R::now());
                        let touch = b.next_touch();
                        push_idle(
                            &mut b.tcp_idle,
                            server,
                            stream,
                            now,
                            touch,
                            pool.config.max_idle_per_key,
                            pool.config.max_server_buckets,
                            &mut evicted,
                        );
                    }
                    drop(evicted);
                } else {
                    drop(stream);
                }
                return Ok(reply);
            }
            Err(err) => {
                drop(stream);
                if reuse == ConnReuse::Reused && is_reused_framed_close(&err) && !retried {
                    retried = true;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

#[cfg(feature = "dot")]
pub(super) async fn async_io_dot_exchange<R: crate::runtime::RuntimeCompletion>(
    pool: &DnsConnPool,
    server: SocketAddr,
    tls_server_name: &ValidatedTlsServerName,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<Vec<u8>, DnsError> {
    validate_dot_port(server)?;
    let query = FramedDnsQuery::encode(packet)?;
    let bucket = pool.async_io_bucket::<R>();
    let key = FramedServerKey {
        addr: server,
        tls_server_name: Some(Arc::from(tls_server_name.as_str())),
    };
    let mut retried = false;

    loop {
        let reused = if retried {
            None
        } else {
            let mut expired = Vec::new();
            let popped = {
                let mut b = bucket.lock();
                let now = b.at_instant(R::now());
                pop_fresh_idle(
                    &mut b.dot_idle,
                    &key,
                    now,
                    pool.config.encrypted_idle_timeout,
                    &mut expired,
                )
            };
            drop(expired);
            popped
        };

        let (mut stream, reuse) = match reused {
            Some(stream) => (stream, ConnReuse::Reused),
            None => {
                let stream = connect_dns_tls::<super::transport::AsyncIoTransport<R>>(
                    server,
                    tls_server_name.to_pki_server_name(),
                    tls_config.dot_client_config(),
                )
                .await?;
                verify_dot_alpn(stream.tls_connection().alpn_protocol())?;
                (stream, ConnReuse::Fresh)
            }
        };

        match framed_dns_exchange(&mut stream, &query).await {
            Ok(reply) => {
                if reply_matches_query_txid(&query, &reply) {
                    let mut evicted = Vec::new();
                    {
                        let mut b = bucket.lock();
                        let now = b.at_instant(R::now());
                        let touch = b.next_touch();
                        push_idle(
                            &mut b.dot_idle,
                            key,
                            stream,
                            now,
                            touch,
                            pool.config.max_idle_per_key,
                            pool.config.max_server_buckets,
                            &mut evicted,
                        );
                    }
                    drop(evicted);
                } else {
                    drop(stream);
                }
                return Ok(reply);
            }
            Err(err) => {
                drop(stream);
                if reuse == ConnReuse::Reused && is_reused_framed_close(&err) && !retried {
                    retried = true;
                    continue;
                }
                return Err(err);
            }
        }
    }
}

#[cfg(feature = "doh")]
pub(super) async fn async_io_doh_exchange<R: crate::runtime::RuntimeCompletion>(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;

    let bucket = pool.async_io_bucket::<R>();
    let key = DohServerKey::from_endpoint(server, endpoint);
    let mut retried = false;

    loop {
        if !retried {
            // 1. Prefer a reusable inline H2 connection if one is idle.
            let reused_h2 = {
                let mut expired = Vec::new();
                let popped = {
                    let mut b = bucket.lock();
                    let now = b.at_instant(R::now());
                    if let Some(queue) = b.doh_h2_idle.get_mut(&key) {
                        let mut found = None;
                        while let Some((conn, _)) = queue.conns.pop_back() {
                            if conn.is_usable(now, pool.config.encrypted_idle_timeout) {
                                found = Some(conn);
                                break;
                            }
                            expired.push(conn);
                        }
                        if queue.conns.is_empty() {
                            b.doh_h2_idle.remove(&key);
                        }
                        found
                    } else {
                        None
                    }
                };
                drop(expired);
                popped
            };

            if let Some(h2) = reused_h2 {
                match execute_doh_inline_h2_reusable::<_, super::transport::AsyncIoTransport<R>>(
                    h2,
                    endpoint,
                    packet,
                    ConnReuse::Reused,
                )
                .await
                {
                    DohSendOutcome::Reply((reply, keep)) => {
                        if let Some(mut idle) = keep {
                            let mut evicted = Vec::new();
                            {
                                let mut b = bucket.lock();
                                let now = b.at_instant(R::now());
                                idle.touch(now);
                                let touch = b.next_touch();
                                push_idle(
                                    &mut b.doh_h2_idle,
                                    key,
                                    idle,
                                    now,
                                    touch,
                                    pool.config.max_idle_per_key,
                                    pool.config.max_server_buckets,
                                    &mut evicted,
                                );
                            }
                            drop(evicted);
                        }
                        return Ok(reply);
                    }
                    DohSendOutcome::Failed { error, retry, .. } => {
                        if retry == RetryDisposition::Retryable {
                            retried = true;
                            continue;
                        }
                        return Err(error);
                    }
                }
            }

            // 2. Otherwise try an idle H1 keep-alive connection.
            let reused_h1 = {
                let mut expired = Vec::new();
                let popped = {
                    let mut b = bucket.lock();
                    let now = b.at_instant(R::now());
                    if let Some(queue) = b.doh_h1_idle.get_mut(&key) {
                        let mut found = None;
                        while let Some((conn, _)) = queue.conns.pop_back() {
                            if !conn.is_expired(now, pool.config.encrypted_idle_timeout) {
                                found = Some(conn);
                                break;
                            }
                            expired.push(conn);
                        }
                        if queue.conns.is_empty() {
                            b.doh_h1_idle.remove(&key);
                        }
                        found
                    } else {
                        None
                    }
                };
                drop(expired);
                popped
            };

            if let Some(h1) = reused_h1 {
                match execute_doh_h1_reusable::<_, super::transport::AsyncIoTransport<R>>(
                    h1,
                    endpoint,
                    packet,
                    ConnReuse::Reused,
                )
                .await
                {
                    DohSendOutcome::Reply((reply, keep)) => {
                        if let Some(mut idle) = keep {
                            let mut evicted = Vec::new();
                            {
                                let mut b = bucket.lock();
                                let now = b.at_instant(R::now());
                                idle.touch(now);
                                let touch = b.next_touch();
                                push_idle(
                                    &mut b.doh_h1_idle,
                                    key,
                                    idle,
                                    now,
                                    touch,
                                    pool.config.max_idle_per_key,
                                    pool.config.max_server_buckets,
                                    &mut evicted,
                                );
                            }
                            drop(evicted);
                        }
                        return Ok(reply);
                    }
                    DohSendOutcome::Failed { error, retry, .. } => {
                        if retry == RetryDisposition::Retryable {
                            retried = true;
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
        }

        // 3. Dial fresh TLS + negotiate ALPN.
        let tls_stream = connect_dns_tls::<super::transport::AsyncIoTransport<R>>(
            server,
            endpoint.tls_server_name.to_pki_server_name(),
            tls_config.doh_client_config(),
        )
        .await?;
        let version = verify_doh_alpn(tls_stream.tls_connection().alpn_protocol())?;
        let timeline = {
            let mut b = bucket.lock();
            b.timeline(R::now())
        };
        match version {
            DohHttpVersion::Http2 => {
                let h2 = handshake_inline_h2::<_, super::transport::AsyncIoTransport<R>>(
                    tls_stream, timeline,
                )
                .await?;
                let (reply, keep) = match execute_doh_inline_h2_reusable::<
                    _,
                    super::transport::AsyncIoTransport<R>,
                >(h2, endpoint, packet, ConnReuse::Fresh)
                .await
                {
                    DohSendOutcome::Reply(res) => res,
                    DohSendOutcome::Failed { error, retry, .. } => {
                        if retry == RetryDisposition::Retryable && !retried {
                            retried = true;
                            continue;
                        }
                        return Err(error);
                    }
                };
                if let Some(mut idle) = keep {
                    let mut evicted = Vec::new();
                    {
                        let mut b = bucket.lock();
                        let now = b.at_instant(R::now());
                        idle.touch(now);
                        let touch = b.next_touch();
                        push_idle(
                            &mut b.doh_h2_idle,
                            key,
                            idle,
                            now,
                            touch,
                            pool.config.max_idle_per_key,
                            pool.config.max_server_buckets,
                            &mut evicted,
                        );
                    }
                    drop(evicted);
                }
                return Ok(reply);
            }
            DohHttpVersion::Http1 => {
                let h1 = handshake_h1_conn::<_, super::transport::AsyncIoTransport<R>>(
                    tls_stream, timeline,
                )
                .await?;
                let (reply, keep) = match execute_doh_h1_reusable::<
                    _,
                    super::transport::AsyncIoTransport<R>,
                >(h1, endpoint, packet, ConnReuse::Fresh)
                .await
                {
                    DohSendOutcome::Reply(res) => res,
                    DohSendOutcome::Failed { error, retry, .. } => {
                        if retry == RetryDisposition::Retryable && !retried {
                            retried = true;
                            continue;
                        }
                        return Err(error);
                    }
                };
                if let Some(mut idle) = keep {
                    let mut evicted = Vec::new();
                    {
                        let mut b = bucket.lock();
                        let now = b.at_instant(R::now());
                        idle.touch(now);
                        let touch = b.next_touch();
                        push_idle(
                            &mut b.doh_h1_idle,
                            key,
                            idle,
                            now,
                            touch,
                            pool.config.max_idle_per_key,
                            pool.config.max_server_buckets,
                            &mut evicted,
                        );
                    }
                    drop(evicted);
                }
                return Ok(reply);
            }
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::collections::{HashMap, VecDeque};
    use std::future::Future;
    use std::io;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use parking_lot::Mutex;

    use super::framed::{FramedSendOutcome, new_framed_mux};
    use super::sync::{
        DialLeaderGuard, DialOutcome, DialSlot, ShutdownSignal, ShutdownSubscription, reply_channel,
    };
    use super::{
        ConnReuse, IdleQueue, RetryDisposition, pop_fresh_idle, push_idle, reply_matches_query_txid,
    };
    use crate::core::time::Timeline;
    use crate::dns::DnsError;
    use crate::dns::driver::transport::{DnsTransport, FramedDnsQuery};

    thread_local! {
        static DNS_POOL_CLOCK: Cell<Option<Instant>> = const { Cell::new(None) };
    }

    fn fuzz_now() -> Instant {
        DNS_POOL_CLOCK.with(|cell| {
            let current = cell.get().unwrap_or_else(Instant::now);
            cell.set(Some(current));
            current
        })
    }

    fn reset_clock() {
        DNS_POOL_CLOCK.with(|cell| cell.set(Some(Instant::now())));
    }

    fn advance_clock(delta: Duration) {
        DNS_POOL_CLOCK.with(|cell| {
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
        write_zero_once: bool,
        read_interrupted_once: bool,
        write_interrupted_once: bool,
        write_pending_once: bool,
        max_read_chunk: usize,
        max_write_chunk: usize,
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
                max_read_chunk: usize::MAX,
                max_write_chunk: usize::MAX,
            }
        }
    }

    struct DuplexInner {
        c2s: Mutex<PipeSide>,
        s2c: Mutex<PipeSide>,
    }

    #[derive(Clone)]
    struct FuzzMemoryDuplex {
        inner: Arc<DuplexInner>,
    }

    impl FuzzMemoryDuplex {
        fn new() -> Self {
            Self {
                inner: Arc::new(DuplexInner {
                    c2s: Mutex::new(PipeSide::new()),
                    s2c: Mutex::new(PipeSide::new()),
                }),
            }
        }

        fn push_server_bytes(&self, bytes: &[u8]) {
            self.inner.s2c.lock().buf.extend(bytes);
        }

        fn close_server(&self) {
            self.inner.s2c.lock().closed = true;
        }
    }

    impl hyper::rt::Read for FuzzMemoryDuplex {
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

    impl hyper::rt::Write for FuzzMemoryDuplex {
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
            if pipe.write_zero_once {
                pipe.write_zero_once = false;
                return Poll::Ready(Ok(0));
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
        type TcpStream = FuzzMemoryDuplex;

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

    #[derive(Clone, Debug)]
    pub enum FuzzFramedMuxOp {
        SendQuery {
            txid: u16,
            reuse: bool,
            short_malformed: bool,
        },
        PollDriver,
        PollQuery {
            idx: u8,
        },
        CancelQuery {
            idx: u8,
        },
        PushValidReply {
            txid: u16,
            extra_len: u8,
        },
        PushRawServerBytes(Vec<u8>),
        InjectFault(u8),
        CloseServer,
        AdvanceClock {
            ms: u64,
        },
        TriggerShutdown,
    }

    fn make_framed_query(txid: u16, short_malformed: bool) -> Option<FramedDnsQuery> {
        if short_malformed {
            return FramedDnsQuery::encode(&[0x01]).ok();
        }
        let mut wire = vec![0u8; 12];
        wire[0..2].copy_from_slice(&txid.to_be_bytes());
        wire[2] = 0x01; // RD
        FramedDnsQuery::encode(&wire).ok()
    }

    fn make_framed_reply_bytes(txid: u16, extra_len: u8) -> Vec<u8> {
        let body_len = 12usize + usize::from(extra_len % 32);
        let mut frame = Vec::with_capacity(2 + body_len);
        frame.extend_from_slice(&(body_len as u16).to_be_bytes());
        frame.extend_from_slice(&txid.to_be_bytes());
        frame.push(0x81);
        frame.push(0x80);
        frame.resize(2 + body_len, 0);
        frame
    }

    pub fn run_framed_mux_sequence(
        idle_timeout_ms: u64,
        max_in_flight: usize,
        read_chunk: usize,
        write_chunk: usize,
        ops: &[FuzzFramedMuxOp],
    ) {
        reset_clock();
        let duplex = FuzzMemoryDuplex::new();
        duplex.inner.s2c.lock().max_read_chunk = read_chunk.clamp(1, 64);
        duplex.inner.c2s.lock().max_write_chunk = write_chunk.clamp(1, 64);

        let shutdown = Arc::new(ShutdownSignal::new());
        let evict_count = Arc::new(AtomicUsize::new(0));
        let evict_clone = Arc::clone(&evict_count);

        let evicted_id = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let evicted_id_clone = Arc::clone(&evicted_id);

        let (handle, driver) = new_framed_mux::<FuzzMemoryDuplex, FuzzDnsTransport, _>(
            duplex.clone(),
            Duration::from_millis(idle_timeout_ms.clamp(1, 30_000)),
            max_in_flight.clamp(1, 8),
            Arc::clone(&shutdown),
            move |id| {
                evicted_id_clone.store(id, Ordering::Relaxed);
                evict_clone.fetch_add(1, Ordering::Relaxed);
            },
        );
        let handle_id = handle.id();
        assert_ne!(handle_id, 0, "FramedMuxHandle::id must be non-zero");
        let mut driver_fut = Box::pin(driver.run());
        let mut driver_done = false;
        let mut sole_mismatch_deliveries = 0usize;
        type BoxedQueryFuture = Pin<Box<dyn Future<Output = FramedSendOutcome>>>;
        let mut queries: Vec<(u16, BoxedQueryFuture)> = Vec::new();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut verify_reply = |expected_txid: u16,
                                reply: &[u8],
                                h: &super::framed::FramedMuxHandle| {
            let matches_txid =
                reply.len() >= 2 && u16::from_be_bytes([reply[0], reply[1]]) == expected_txid;
            if !matches_txid {
                sole_mismatch_deliveries += 1;
                assert_eq!(
                    sole_mismatch_deliveries, 1,
                    "framed mux delivered more than one mismatched/truncated reply on one connection"
                );
                assert!(
                    !h.is_usable(),
                    "connection must close and become unusable immediately after sole-waiter mismatched reply"
                );
            }
        };

        for op in ops.iter().take(64) {
            match op {
                FuzzFramedMuxOp::SendQuery {
                    txid,
                    reuse,
                    short_malformed,
                } => {
                    if queries.len() < 12
                        && let Some(q) = make_framed_query(*txid, *short_malformed)
                    {
                        let h = handle.clone();
                        let mode = if *reuse {
                            ConnReuse::Reused
                        } else {
                            ConnReuse::Fresh
                        };
                        let mut fut: BoxedQueryFuture =
                            Box::pin(async move { h.send_query(q, mode).await });
                        match fut.as_mut().poll(&mut cx) {
                            Poll::Pending => queries.push((*txid, fut)),
                            Poll::Ready(FramedSendOutcome::Reply(reply)) => {
                                verify_reply(*txid, &reply, &handle);
                            }
                            Poll::Ready(FramedSendOutcome::Failed { error, retry }) => {
                                if *short_malformed {
                                    assert_eq!(retry, RetryDisposition::Terminal);
                                    assert!(matches!(
                                        error,
                                        DnsError::Framing(
                                            crate::dns::DnsFramingKind::QueryFrameTooShort { .. }
                                        )
                                    ));
                                }
                            }
                        }
                    }
                }
                FuzzFramedMuxOp::PollDriver => {
                    if !driver_done && driver_fut.as_mut().poll(&mut cx).is_ready() {
                        driver_done = true;
                    }
                }
                FuzzFramedMuxOp::PollQuery { idx } => {
                    if !queries.is_empty() {
                        let i = usize::from(*idx) % queries.len();
                        if let Poll::Ready(outcome) = queries[i].1.as_mut().poll(&mut cx) {
                            let (expected_txid, _) = queries.swap_remove(i);
                            if let FramedSendOutcome::Reply(reply) = outcome {
                                verify_reply(expected_txid, &reply, &handle);
                            }
                        }
                    }
                }
                FuzzFramedMuxOp::CancelQuery { idx } => {
                    if !queries.is_empty() {
                        let i = usize::from(*idx) % queries.len();
                        drop(queries.swap_remove(i));
                    }
                }
                FuzzFramedMuxOp::PushValidReply { txid, extra_len } => {
                    duplex.push_server_bytes(&make_framed_reply_bytes(*txid, *extra_len));
                }
                FuzzFramedMuxOp::PushRawServerBytes(raw) => {
                    duplex.push_server_bytes(&raw[..raw.len().min(128)]);
                }
                FuzzFramedMuxOp::InjectFault(kind) => match kind % 6 {
                    0 => duplex.inner.s2c.lock().read_interrupted_once = true,
                    1 => duplex.inner.c2s.lock().write_interrupted_once = true,
                    2 => duplex.inner.c2s.lock().write_pending_once = true,
                    3 => duplex.inner.c2s.lock().write_zero_once = true,
                    4 => duplex.inner.s2c.lock().read_error = Some(io::ErrorKind::ConnectionReset),
                    _ => duplex.inner.c2s.lock().write_error = Some(io::ErrorKind::BrokenPipe),
                },
                FuzzFramedMuxOp::CloseServer => duplex.close_server(),
                FuzzFramedMuxOp::AdvanceClock { ms } => {
                    advance_clock(Duration::from_millis((*ms).min(60_000)));
                }
                FuzzFramedMuxOp::TriggerShutdown => shutdown.trigger(),
            }

            if driver_done {
                assert!(
                    !handle.is_usable(),
                    "handle must not report usable after driver exited"
                );
            }
        }

        // Teardown: trigger shutdown, drive to completion, verify single eviction and no hung queries.
        shutdown.trigger();
        if !driver_done {
            for _ in 0..128 {
                if driver_fut.as_mut().poll(&mut cx).is_ready() {
                    driver_done = true;
                    break;
                }
            }
        }
        assert!(driver_done, "FramedMuxDriver failed to exit after shutdown");
        assert_eq!(
            evict_count.load(Ordering::Relaxed),
            1,
            "FramedMuxDriver must invoke on_evict exactly once"
        );
        assert_eq!(
            evicted_id.load(Ordering::Relaxed),
            handle_id,
            "FramedMuxDriver must pass its own handle id to on_evict"
        );
        assert!(
            !handle.is_usable(),
            "handle must be unusable after shutdown"
        );
        for (expected_txid, mut fut) in queries {
            let poll = fut.as_mut().poll(&mut cx);
            assert!(
                poll.is_ready(),
                "query future remained Pending after FramedMuxDriver exited"
            );
            if let Poll::Ready(FramedSendOutcome::Reply(reply)) = poll {
                verify_reply(expected_txid, &reply, &handle);
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzIdleOp {
        Push { key: u8, conn: u64 },
        Pop { key: u8 },
        Advance { ms: u64 },
    }

    pub fn run_sync_and_idle_pool_invariants(
        max_idle_per_key: usize,
        max_buckets: usize,
        idle_timeout_ms: u64,
        idle_ops: &[FuzzIdleOp],
        drop_leader_without_complete: bool,
        raw_reply: &[u8],
    ) {
        reset_clock();

        // 1. Single-flight DialSlot + DialLeaderGuard + ShutdownSignal invariants.
        let signal = Arc::new(ShutdownSignal::new());
        let sub = ShutdownSubscription::new(Arc::clone(&signal));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(!sub.poll_triggered(&mut cx));

        let slot = Arc::new(DialSlot::new());
        let cleared = Arc::new(AtomicUsize::new(0));
        let cleared_clone = Arc::clone(&cleared);
        let slot_id = slot.id();
        let guard = DialLeaderGuard::new(Arc::clone(&slot), move |id| {
            assert_eq!(id, slot_id);
            cleared_clone.fetch_add(1, Ordering::Relaxed);
        });
        let mut f1 = slot.wait();
        let mut f2 = slot.wait();
        assert!(Pin::new(&mut f1).poll(&mut cx).is_pending());
        assert!(Pin::new(&mut f2).poll(&mut cx).is_pending());
        drop(f2);

        if drop_leader_without_complete {
            drop(guard);
            assert_eq!(cleared.load(Ordering::Relaxed), 1);
            assert!(matches!(
                Pin::new(&mut f1).poll(&mut cx),
                Poll::Ready(DialOutcome::LeaderCanceled)
            ));
        } else if raw_reply.is_empty() {
            guard.complete(DialOutcome::Failed(DnsError::UnexpectedEof));
            assert_eq!(cleared.load(Ordering::Relaxed), 1);
            assert!(matches!(
                Pin::new(&mut f1).poll(&mut cx),
                Poll::Ready(DialOutcome::Failed(DnsError::UnexpectedEof))
            ));
        } else {
            guard.complete(DialOutcome::Ready);
            assert_eq!(cleared.load(Ordering::Relaxed), 1);
            assert!(matches!(
                Pin::new(&mut f1).poll(&mut cx),
                Poll::Ready(DialOutcome::Ready)
            ));
        }

        // ReplyChannel cancel-before-send safety.
        let canceled_hits = Arc::new(AtomicUsize::new(0));
        let ch_hits = Arc::clone(&canceled_hits);
        let (tx, rx) = reply_channel::<u32, _>(move || {
            ch_hits.fetch_add(1, Ordering::Relaxed);
        });
        drop(rx);
        assert_eq!(canceled_hits.load(Ordering::Relaxed), 1);
        assert!(tx.is_canceled());
        tx.send(42);

        signal.trigger();
        assert!(sub.poll_triggered(&mut cx));
        drop(sub);

        // 2. IdleQueue LRU + expiry invariants.
        let timeline = Timeline::new(fuzz_now());
        let max_idle = max_idle_per_key.min(6);
        let max_b = max_buckets.clamp(1, 6);
        let timeout = Duration::from_millis(idle_timeout_ms.clamp(1, 60_000));
        let mut map: HashMap<u8, IdleQueue<u64>> = HashMap::new();
        let mut touch: u64 = 0;

        for &op in idle_ops.iter().take(48) {
            match op {
                FuzzIdleOp::Push { key, conn } => {
                    touch = touch.wrapping_add(1);
                    let mut evicted = Vec::new();
                    push_idle(
                        &mut map,
                        key % 8,
                        conn,
                        timeline.at(fuzz_now()),
                        touch,
                        max_idle,
                        max_b,
                        &mut evicted,
                    );
                }
                FuzzIdleOp::Pop { key } => {
                    let mut expired = Vec::new();
                    let _ = pop_fresh_idle(
                        &mut map,
                        &(key % 8),
                        timeline.at(fuzz_now()),
                        timeout,
                        &mut expired,
                    );
                }
                FuzzIdleOp::Advance { ms } => {
                    advance_clock(Duration::from_millis(ms.min(120_000)));
                }
            }
            assert!(
                map.len() <= max_b,
                "idle map exceeded max_buckets ({} > {max_b})",
                map.len()
            );
            for queue in map.values() {
                assert!(
                    queue.conns.len() <= max_idle,
                    "idle queue exceeded max_idle_per_key ({} > {max_idle})",
                    queue.conns.len()
                );
            }
        }

        // 3. TXID reply matcher edge-case safety.
        if let Ok(sample_query) = FramedDnsQuery::encode(&[0x12, 0x34, 0x01, 0x00]) {
            let matched = reply_matches_query_txid(&sample_query, raw_reply);
            let expected = raw_reply.len() >= 2 && raw_reply[0] == 0x12 && raw_reply[1] == 0x34;
            assert_eq!(matched, expected);
        }
    }
}

#[cfg(test)]
mod tests;
