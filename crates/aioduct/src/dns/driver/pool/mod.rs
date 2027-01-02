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
//!   - `TokioRuntime` buckets are scoped by `TokioRuntimeId` with a
//!     per-runtime drop sentinel so distinct `BlockingTokioClient` sessions or
//!     Tokio runtimes never cross-pollinate or hang.
//!   - `SmolRuntime` uses a resolver-owned `Send + Sync` bucket torn down
//!     immediately via [`ShutdownSignal`] when [`DnsConnPool`] drops.
//!   - `CompioRuntime` (`!Send`) uses a thread-local bucket keyed by
//!     `(resolver_id, CompioRuntimeScope)` with a per-runtime drop sentinel so
//!     `!Send` sockets stay strictly on their owning Compio runtime and drop
//!     synchronously when that runtime drops.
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
use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::net::SocketAddr;
#[cfg(feature = "doh")]
use std::ops::ControlFlow;
#[cfg(feature = "compio")]
use std::rc::Rc;
use std::sync::Arc;
#[cfg(feature = "tokio")]
use std::sync::Weak;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
use self::framed::{FramedMuxDriver, new_framed_mux};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use self::framed::{FramedMuxHandle, FramedSendOutcome};
#[cfg(feature = "compio")]
use self::sync::next_pool_id;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use self::sync::{DialLeaderGuard, DialOutcome, DialSlot, ShutdownSignal};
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
    AsyncIoTcpStream, AsyncIoTransport, DnsTransport, FramedDnsQuery, framed_dns_exchange,
    map_connect_error,
};
#[cfg(any(
    feature = "doh",
    feature = "dot",
    all(
        any(feature = "doq", feature = "doh3"),
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
use crate::core::time::MonoTime;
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
pub(super) use crate::dns::proto::ConnReuse;
#[cfg(any(
    all(
        feature = "doh",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    ),
    all(feature = "dns", feature = "__fuzz")
))]
pub(super) use crate::dns::proto::H2ConnAction;
#[cfg(any(
    feature = "doh",
    all(
        any(feature = "doq", feature = "doh3"),
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    ),
    test,
    feature = "__fuzz"
))]
pub(super) use crate::dns::proto::RetryDisposition;
#[cfg(any(
    feature = "doh",
    all(
        feature = "doh3",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
use crate::dns::proto::doh::{DohExchangeReply, validate_doh_query_packet_len};
#[cfg(all(
    feature = "doq",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use crate::dns::proto::doq::{encode_doq_query_frame, validate_doq_port};
#[cfg(feature = "dot")]
use crate::dns::proto::framed::validate_dot_port;
#[cfg(any(
    all(
        feature = "doh",
        any(feature = "tokio", feature = "smol", feature = "compio")
    ),
    all(
        any(feature = "doq", feature = "doh3"),
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
use crate::dns::proto::pool::ConnEviction;
pub(crate) use crate::dns::proto::pool::DnsPoolConfig;
#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
use crate::dns::proto::pool::DohAttemptPolicy;
#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use crate::dns::proto::pool::{ConnUsability, QuicAttemptPolicy};
#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
use crate::dns::proto::pool::{
    DohAcquireDecision, DohAcquireHooks, DohAcquirePolicy, DohPoolBucket, EvictedDohEntry,
};
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
use crate::dns::proto::pool::{
    EvictedMuxEntry, FramedAttemptPolicy, FramedFailureAction, MuxAcquireDecision, MuxPoolBucket,
};
use crate::dns::proto::pool::{IdlePoolBucket, InlineKeepAliveAttemptPolicy, RetryAction};
use crate::runtime::RuntimeCompletion;
#[cfg(feature = "compio")]
use crate::runtime::compio_rt::CompioRuntimeScope;
#[cfg(feature = "tokio")]
use crate::runtime::tokio_rt::{TokioRuntimeId, TokioRuntimeScope};
#[cfg(feature = "smol")]
use crate::runtime::{RuntimePoll, SmolRuntime};
#[cfg(any(feature = "dot", feature = "doh"))]
use crate::tls::TlsStream;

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
type TokioStream = <super::transport::TokioTransport as DnsTransport>::TcpStream;
#[cfg(feature = "smol")]
type SmolStream = <super::transport::SmolTransport as DnsTransport>::TcpStream;
#[cfg(feature = "compio")]
type CompioStream = <super::transport::CompioTransport as DnsTransport>::TcpStream;

// ── Per-runtime connection bucket (shared by Tokio, Smol, and Compio) ────────

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
trait QuicMuxHandle: Clone {
    fn id(&self) -> u64;
    fn is_usable(&self, now: MonoTime) -> bool;
    fn retire(&self);

    fn usability(&self, now: MonoTime) -> ConnUsability {
        if self.is_usable(now) {
            ConnUsability::Usable
        } else {
            ConnUsability::Unusable
        }
    }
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
trait QuicPoolKey<S>: Eq + Hash + Clone + 'static
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    type Handle: QuicMuxHandle;

    fn bucket_mut(
        bucket: &mut RuntimeBucket<S>,
    ) -> &mut MuxPoolBucket<Self, Self::Handle, Arc<DialSlot>>;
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

    fn bucket_mut(
        bucket: &mut RuntimeBucket<S>,
    ) -> &mut MuxPoolBucket<Self, Self::Handle, Arc<DialSlot>> {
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

    fn bucket_mut(
        bucket: &mut RuntimeBucket<S>,
    ) -> &mut MuxPoolBucket<Self, Self::Handle, Arc<DialSlot>> {
        &mut bucket.doh3
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) struct RuntimeBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    generation: u64,
    framed: MuxPoolBucket<FramedServerKey, FramedMuxHandle, Arc<DialSlot>>,
    #[cfg(feature = "doh")]
    doh: DohPoolBucket<DohServerKey, PooledH2Handle, IdleH1Conn<TlsStream<S>>, Arc<DialSlot>>,
    #[cfg(feature = "doq")]
    doq: MuxPoolBucket<DoqServerKey, DoqMuxHandle, Arc<DialSlot>>,
    #[cfg(feature = "doh3")]
    doh3: MuxPoolBucket<Doh3ServerKey, Doh3MuxHandle, Arc<DialSlot>>,
    #[cfg(not(feature = "doh"))]
    _stream: std::marker::PhantomData<fn() -> S>,
}

/// Drained contents of a [`RuntimeBucket`] extracted on topology generation
/// rotation so every handle can be retired and dropped outside the bucket lock.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
#[must_use = "retire and drop drained handles outside the bucket lock"]
pub(super) struct RetiredBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    framed: Vec<EvictedMuxEntry<FramedMuxHandle, Arc<DialSlot>>>,
    #[cfg(feature = "doh")]
    doh: Vec<EvictedDohEntry<PooledH2Handle, IdleH1Conn<TlsStream<S>>, Arc<DialSlot>>>,
    #[cfg(feature = "doq")]
    doq: Vec<EvictedMuxEntry<DoqMuxHandle, Arc<DialSlot>>>,
    #[cfg(feature = "doh3")]
    doh3: Vec<EvictedMuxEntry<Doh3MuxHandle, Arc<DialSlot>>>,
    #[cfg(not(feature = "doh"))]
    _stream: std::marker::PhantomData<fn() -> S>,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<S> RetiredBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    pub(super) fn retire_and_drop(self) {
        for entry in self.framed {
            retire_framed_entry(Some(entry));
        }
        #[cfg(feature = "doq")]
        for entry in self.doq {
            retire_quic_entry(Some(entry));
        }
        #[cfg(feature = "doh3")]
        for entry in self.doh3 {
            retire_quic_entry(Some(entry));
        }
        #[cfg(feature = "doh")]
        drop(self.doh);
    }
}

/// Outcome of attempting to install a newly dialed multiplexed handle into a
/// generation-tracked [`RuntimeBucket`].
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PoolInstall {
    /// Installed into the bucket matching the dial's topology generation.
    Installed,
    /// Skipped installation because the bucket rotated to a newer topology
    /// generation while dialing; the caller owns retiring the detached handle
    /// once its own query finishes or is cancelled.
    Detached,
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl<S> RuntimeBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    #[cfg(any(feature = "smol", test))]
    pub(super) fn new() -> Self {
        Self::new_with_generation(0)
    }

    pub(super) fn new_with_generation(generation: u64) -> Self {
        Self {
            generation,
            framed: MuxPoolBucket::new(),
            #[cfg(feature = "doh")]
            doh: DohPoolBucket::new(),
            #[cfg(feature = "doq")]
            doq: MuxPoolBucket::new(),
            #[cfg(feature = "doh3")]
            doh3: MuxPoolBucket::new(),
            #[cfg(not(feature = "doh"))]
            _stream: std::marker::PhantomData,
        }
    }

    /// Advance this bucket's generation and drain every pooled entry when
    /// `generation` is newer than the bucket's current generation.
    pub(super) fn retire_for_generation(&mut self, generation: u64) -> Option<RetiredBucket<S>> {
        if self.generation >= generation {
            return None;
        }
        self.generation = generation;
        Some(RetiredBucket {
            framed: self.framed.drain_all(),
            #[cfg(feature = "doh")]
            doh: self.doh.drain_all(),
            #[cfg(feature = "doq")]
            doq: self.doq.drain_all(),
            #[cfg(feature = "doh3")]
            doh3: self.doh3.drain_all(),
            #[cfg(not(feature = "doh"))]
            _stream: std::marker::PhantomData,
        })
    }
}

/// Abstract lock/cell accessor unifying [`SendBucketHandle`] (`Send` runtimes)
/// and [`CompioBucketHandle`] (`!Send` Compio).
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
pub(super) trait BucketAccess<S>: 'static
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn with_bucket<R>(&self, f: impl FnOnce(&mut RuntimeBucket<S>) -> R) -> R;
    fn clone_access(&self) -> Self;

    /// Synchronize this bucket handle against the owning [`DnsConnPool`]'s
    /// atomic topology generation before checkout, install, or keep-alive
    /// parking so cross-thread generation rotations take effect immediately
    /// across in-flight retries and mid-dial completions.
    fn sync_for_checkout(&self) {}
}

/// `Send` runtime bucket handle paired with the owning [`DnsConnPool`]'s
/// atomic topology generation so every checkout, install, and keep-alive park
/// inside an in-flight retry loop observes concurrent `sync_generation`
/// updates immediately.
#[cfg(any(feature = "tokio", feature = "smol"))]
struct SendBucketHandle<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    bucket: Arc<Mutex<RuntimeBucket<S>>>,
    pool_generation: Arc<AtomicU64>,
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<S> Clone for SendBucketHandle<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn clone(&self) -> Self {
        Self {
            bucket: Arc::clone(&self.bucket),
            pool_generation: Arc::clone(&self.pool_generation),
        }
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<S> BucketAccess<S> for SendBucketHandle<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    fn with_bucket<R>(&self, f: impl FnOnce(&mut RuntimeBucket<S>) -> R) -> R {
        let mut guard = self.bucket.lock();
        f(&mut guard)
    }

    fn clone_access(&self) -> Self {
        self.clone()
    }

    fn sync_for_checkout(&self) {
        let target = self.pool_generation.load(Ordering::Acquire);
        let retired = self.bucket.lock().retire_for_generation(target);
        if let Some(retired) = retired {
            retired.retire_and_drop();
        }
    }
}

#[cfg(test)]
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

#[cfg(test)]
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

/// Parameters shared by [`QuicMuxSpawner::install_and_spawn`] and
/// [`DohH2Spawner::handshake_install_and_spawn`] (and their helper builders).
#[cfg(any(
    all(
        any(feature = "doq", feature = "doh3"),
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    ),
    all(
        feature = "doh",
        any(feature = "tokio", feature = "smol", feature = "compio")
    )
))]
struct PoolInstallSpec<'a, K> {
    key: &'a K,
    expected_generation: u64,
    config: DnsPoolConfig,
    shutdown: Arc<ShutdownSignal>,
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
        spec: PoolInstallSpec<'_, K>,
    ) -> (K::Handle, PoolInstall);
}

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
struct RetireQuicOnDrop<H: QuicMuxHandle>(Option<H>);

#[cfg(all(
    any(feature = "doq", feature = "doh3"),
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
impl<H: QuicMuxHandle> Drop for RetireQuicOnDrop<H> {
    fn drop(&mut self) {
        retire_quic_handle(self.0.take());
    }
}

/// Shared pooled QUIC (DoQ & DoH3) acquisition helpers (deduplicated across
/// Tokio, Smol, Compio, and fake runtimes).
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
fn retire_quic_entry<H: QuicMuxHandle>(entry: Option<EvictedMuxEntry<H, Arc<DialSlot>>>) {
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
) -> (MuxAcquireDecision<K::Handle, Arc<DialSlot>>, u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
    K: QuicPoolKey<BucketStream>,
{
    bucket.sync_for_checkout();
    let (outcome, generation) = bucket.with_bucket(|b| {
        let generation = b.generation;
        let outcome = K::bucket_mut(b).acquire(
            key,
            config.max_server_buckets,
            |handle| handle.is_usable(now),
            || Arc::new(DialSlot::new()),
        );
        (outcome, generation)
    });
    retire_quic_handle(outcome.evicted_conn);
    retire_quic_entry(outcome.evicted_entry);
    (outcome.decision, generation)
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
    let cleared_dial =
        bucket.with_bucket(|b| K::bucket_mut(b).clear_dial_if(key, |d| d.id() == slot_id));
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
    let evicted_conn =
        bucket.with_bucket(|b| K::bucket_mut(b).evict_conn_if(key, |c| c.id() == conn_id));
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
    expected_generation: u64,
    now: MonoTime,
    config: DnsPoolConfig,
) -> PoolInstall
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
    K: QuicPoolKey<BucketStream>,
{
    bucket.sync_for_checkout();
    let outcome = bucket.with_bucket(|b| {
        if b.generation != expected_generation {
            return Err(handle);
        }
        Ok(K::bucket_mut(b).install(key, handle, config.max_server_buckets, |c| c.is_usable(now)))
    });
    match outcome {
        Ok(outcome) => {
            retire_quic_handle(outcome.replaced_conn);
            retire_quic_entry(outcome.evicted_entry);
            PoolInstall::Installed
        }
        Err(stale_handle) => {
            drop(stale_handle);
            PoolInstall::Detached
        }
    }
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
    spec: PoolInstallSpec<'_, DoqServerKey>,
) -> (
    DoqMuxHandle,
    DoqMuxDriver<T, impl FnOnce(u64) + 'static>,
    PoolInstall,
)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<BucketStream>,
{
    let evict_bucket = bucket.clone_access();
    let evict_key = spec.key.clone();
    let (handle, driver) = new_doq_mux::<T, _>(
        established,
        spec.config.encrypted_idle_timeout,
        spec.config.max_in_flight_per_conn,
        spec.shutdown,
        move |conn_id| evict_quic_id(&evict_bucket, &evict_key, conn_id),
    );
    let installed = install_quic_handle(
        bucket,
        spec.key,
        handle.clone(),
        spec.expected_generation,
        T::now(),
        spec.config,
    );
    (handle, driver, installed)
}

/// Target upstream server address, SNI, and TLS configuration for a pooled
/// DoT or RFC 9250 DoQ exchange.
#[cfg(any(
    all(
        feature = "dot",
        any(feature = "tokio", feature = "smol", feature = "compio")
    ),
    all(
        feature = "doq",
        any(feature = "tokio", feature = "smol", feature = "compio", test)
    )
))]
struct TlsPoolTarget<'a> {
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
    target: TlsPoolTarget<'_>,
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
    let mut policy = QuicAttemptPolicy::new();

    loop {
        let (decision, dial_generation) = acquire_quic_from_bucket(bucket, &key, T::now(), config);
        let (handle, reuse, install) = match decision {
            MuxAcquireDecision::UseHandle(handle) => {
                (handle, ConnReuse::Reused, PoolInstall::Installed)
            }
            MuxAcquireDecision::WaitDial(slot) => match slot.wait().await {
                DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                #[cfg(feature = "doh")]
                DialOutcome::NegotiatedHttp1 => continue,
                DialOutcome::Failed(err) => return Err(err),
            },
            MuxAcquireDecision::LeadDial(slot) => {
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
                )
                .await
                {
                    Ok(est) => est,
                    Err(err) => {
                        guard.complete(DialOutcome::Failed(err.clone()));
                        return Err(err);
                    }
                };

                let (handle, install) = spawner.install_and_spawn(
                    established,
                    bucket,
                    PoolInstallSpec {
                        key: &key,
                        expected_generation: dial_generation,
                        config,
                        shutdown: Arc::clone(shutdown),
                    },
                );
                guard.complete(DialOutcome::Ready);
                (handle, ConnReuse::Fresh, install)
            }
        };
        let _retire_if_detached =
            RetireQuicOnDrop((install == PoolInstall::Detached).then(|| handle.clone()));

        match handle.send_query(framed_query.clone(), reuse).await {
            DoqSendOutcome::Reply(reply) => return Ok(reply),
            DoqSendOutcome::Failed { error, retry } => {
                let action = policy.on_doq_failure(retry, handle.usability(T::now()));
                if action.eviction == ConnEviction::Evict {
                    evict_quic_id(bucket, &key, handle.id());
                }
                if action.retry == RetryAction::Retry {
                    continue;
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
    spec: PoolInstallSpec<'_, Doh3ServerKey>,
) -> (
    Doh3MuxHandle,
    Doh3MuxDriver<T, impl FnOnce(u64) + 'static>,
    PoolInstall,
)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<BucketStream>,
{
    let evict_bucket = bucket.clone_access();
    let evict_key = spec.key.clone();
    let (handle, driver) = new_doh3_mux::<T, _>(
        established,
        spec.config.encrypted_idle_timeout,
        spec.config.max_in_flight_per_conn,
        spec.shutdown,
        move |conn_id| evict_quic_id(&evict_bucket, &evict_key, conn_id),
    );
    let installed = install_quic_handle(
        bucket,
        spec.key,
        handle.clone(),
        spec.expected_generation,
        T::now(),
        spec.config,
    );
    (handle, driver, installed)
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
    let mut policy = QuicAttemptPolicy::new();

    loop {
        let (decision, dial_generation) = acquire_quic_from_bucket(bucket, &key, T::now(), config);
        let (handle, reuse, install) = match decision {
            MuxAcquireDecision::UseHandle(handle) => {
                (handle, ConnReuse::Reused, PoolInstall::Installed)
            }
            MuxAcquireDecision::WaitDial(slot) => match slot.wait().await {
                DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                #[cfg(feature = "doh")]
                DialOutcome::NegotiatedHttp1 => continue,
                DialOutcome::Failed(err) => return Err(err),
            },
            MuxAcquireDecision::LeadDial(slot) => {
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
                )
                .await
                {
                    Ok(est) => est,
                    Err(err) => {
                        guard.complete(DialOutcome::Failed(err.clone()));
                        return Err(err);
                    }
                };

                let (handle, install) = spawner.install_and_spawn(
                    established,
                    bucket,
                    PoolInstallSpec {
                        key: &key,
                        expected_generation: dial_generation,
                        config,
                        shutdown: Arc::clone(shutdown),
                    },
                );
                guard.complete(DialOutcome::Ready);
                (handle, ConnReuse::Fresh, install)
            }
        };
        let _retire_if_detached =
            RetireQuicOnDrop((install == PoolInstall::Detached).then(|| handle.clone()));

        match handle
            .send_query(Arc::clone(target.endpoint), packet.clone(), reuse)
            .await
        {
            Doh3SendOutcome::Reply(reply) => return Ok(reply),
            Doh3SendOutcome::Failed { error, retry } => {
                let action = policy.on_doh3_failure(retry, handle.usability(T::now()));
                if action.eviction == ConnEviction::Evict {
                    evict_quic_id(bucket, &key, handle.id());
                }
                if action.retry == RetryAction::Retry {
                    continue;
                }
                return Err(error);
            }
        }
    }
}

/// Parameters shared by [`FramedMuxSpawner::install_and_spawn`] and
/// [`create_and_install_framed_mux`].
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
struct FramedInstallSpec<'a> {
    key: &'a FramedServerKey,
    expected_generation: u64,
    idle_timeout: Duration,
    config: DnsPoolConfig,
    shutdown: Arc<ShutdownSignal>,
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
        spec: FramedInstallSpec<'_>,
    ) -> (FramedMuxHandle, PoolInstall);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
struct RetireFramedOnDrop(Option<FramedMuxHandle>);

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
impl Drop for RetireFramedOnDrop {
    fn drop(&mut self) {
        retire_framed_handle(self.0.take());
    }
}

// ── Inline keep-alive bucket for custom RuntimeCompletion runtimes ───────────

struct InlineKeepAliveBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    generation: u64,
    tcp_idle: IdlePoolBucket<SocketAddr, S>,
    #[cfg(feature = "dot")]
    dot_idle: IdlePoolBucket<FramedServerKey, TlsStream<S>>,
    #[cfg(feature = "doh")]
    doh_h1_idle: IdlePoolBucket<DohServerKey, IdleH1Conn<TlsStream<S>>>,
    #[cfg(feature = "doh")]
    doh_h2_idle: IdlePoolBucket<DohServerKey, IdleInlineH2Conn<TlsStream<S>>>,
}

#[must_use = "drop drained inline connections outside the bucket lock"]
struct RetiredInlineBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    _tcp: Vec<S>,
    #[cfg(feature = "dot")]
    _dot: Vec<TlsStream<S>>,
    #[cfg(feature = "doh")]
    _doh_h1: Vec<IdleH1Conn<TlsStream<S>>>,
    #[cfg(feature = "doh")]
    _doh_h2: Vec<IdleInlineH2Conn<TlsStream<S>>>,
}

impl<S> InlineKeepAliveBucket<S>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    fn new_with_generation(generation: u64) -> Self {
        Self {
            generation,
            tcp_idle: IdlePoolBucket::new(),
            #[cfg(feature = "dot")]
            dot_idle: IdlePoolBucket::new(),
            #[cfg(feature = "doh")]
            doh_h1_idle: IdlePoolBucket::new(),
            #[cfg(feature = "doh")]
            doh_h2_idle: IdlePoolBucket::new(),
        }
    }

    fn retire_for_generation(&mut self, generation: u64) -> Option<RetiredInlineBucket<S>> {
        if self.generation >= generation {
            return None;
        }
        self.generation = generation;
        Some(RetiredInlineBucket {
            _tcp: self.tcp_idle.drain_all(),
            #[cfg(feature = "dot")]
            _dot: self.dot_idle.drain_all(),
            #[cfg(feature = "doh")]
            _doh_h1: self.doh_h1_idle.drain_all(),
            #[cfg(feature = "doh")]
            _doh_h2: self.doh_h2_idle.drain_all(),
        })
    }
}

// ── Per-resolver DnsConnPool (Send + Sync + 'static) ─────────────────────────

#[cfg(feature = "tokio")]
type TokioBucketsMap = HashMap<TokioRuntimeId, Arc<Mutex<RuntimeBucket<TokioStream>>>>;

/// Resolver-owned connection pool shared across lookups on [`DnsResolver`].
///
/// Always `Send + Sync + 'static`: holds runtime-isolated buckets for `Send`
/// transports and coordinates `!Send` `CompioRuntime` thread-local cleanup via
/// `resolver_id` and `shutdown`.
pub(crate) struct DnsConnPool {
    #[cfg(feature = "compio")]
    resolver_id: u64,
    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
    shutdown: Arc<ShutdownSignal>,
    generation: Arc<AtomicU64>,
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
            #[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
            shutdown: Arc::new(ShutdownSignal::new()),
            generation: Arc::new(AtomicU64::new(0)),
            config,
            #[cfg(feature = "tokio")]
            tokio_buckets: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(feature = "smol")]
            smol_bucket: Arc::new(Mutex::new(RuntimeBucket::new())),
            async_io_buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Retire and evict all pooled connections across all runtime buckets when
    /// the owning resolver's system DNS topology generation advances (for
    /// example on VPN or network interface switches), preventing stale sockets
    /// bound to the old egress path from being reused.
    pub(crate) fn sync_generation(&self, generation: u64) {
        let prev = self.generation.fetch_max(generation, Ordering::AcqRel);
        let target = prev.max(generation);

        if prev < generation {
            #[cfg(feature = "tokio")]
            {
                let buckets: Vec<Arc<Mutex<RuntimeBucket<TokioStream>>>> =
                    self.tokio_buckets.lock().values().cloned().collect();
                for bucket in buckets {
                    let retired = bucket.lock().retire_for_generation(target);
                    if let Some(retired) = retired {
                        retired.retire_and_drop();
                    }
                }
            }
            #[cfg(feature = "smol")]
            {
                let retired = self.smol_bucket.lock().retire_for_generation(target);
                if let Some(retired) = retired {
                    retired.retire_and_drop();
                }
            }
            let async_io: Vec<Arc<Mutex<InlineKeepAliveBucket<AsyncIoTcpStream>>>> =
                self.async_io_buckets.lock().values().cloned().collect();
            for bucket in async_io {
                let retired = bucket.lock().retire_for_generation(target);
                drop(retired);
            }
        }

        // Thread-local Compio buckets on this thread must still sync against
        // `target` even if another thread already bumped `self.generation`.
        #[cfg(feature = "compio")]
        retire_compio_pools_for_generation(self.resolver_id, target);
    }

    #[cfg(feature = "tokio")]
    fn tokio_bucket(&self) -> Option<(TokioRuntimeScope, SendBucketHandle<TokioStream>)> {
        let scope = TokioRuntimeScope::try_current()?;
        let rt_id = scope.id();
        let (bucket, is_new) = {
            let mut map = self.tokio_buckets.lock();
            if let Some(existing) = map.get(&rt_id) {
                (Arc::clone(existing), false)
            } else {
                let current_gen = self.generation.load(Ordering::Acquire);
                let fresh = Arc::new(Mutex::new(RuntimeBucket::new_with_generation(current_gen)));
                map.insert(rt_id, Arc::clone(&fresh));
                (fresh, true)
            }
        };
        let handle = SendBucketHandle {
            bucket,
            pool_generation: Arc::clone(&self.generation),
        };
        // Synchronize against `self.generation` even on existing buckets so a
        // concurrent lookup racing a `sync_generation` update can never check
        // out a stale pre-rotation socket before retirement completes.
        handle.sync_for_checkout();
        if is_new {
            // Spawn one lightweight sentinel on this Tokio runtime so when the
            // runtime drops (for example a `BlockingTokioClient` session), its
            // bucket is synchronously evicted and all idle sockets are closed.
            // Construct `TokioBucketSentinel` outside `async move` so it lives
            // in State 0 and runs `Drop` even if the spawned task is dropped
            // before its first poll.
            struct TokioBucketSentinel {
                weak_map: Weak<Mutex<TokioBucketsMap>>,
                rt_id: TokioRuntimeId,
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
            scope.spawn(async move {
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
        Some((scope, handle))
    }

    #[cfg(feature = "smol")]
    fn smol_bucket(&self) -> SendBucketHandle<SmolStream> {
        let handle = SendBucketHandle {
            bucket: Arc::clone(&self.smol_bucket),
            pool_generation: Arc::clone(&self.generation),
        };
        handle.sync_for_checkout();
        handle
    }

    fn async_io_bucket<R: 'static>(&self) -> Arc<Mutex<InlineKeepAliveBucket<AsyncIoTcpStream>>> {
        let type_id = TypeId::of::<R>();
        let bucket = {
            let mut map = self.async_io_buckets.lock();
            let current_gen = self.generation.load(Ordering::Acquire);
            Arc::clone(map.entry(type_id).or_insert_with(|| {
                Arc::new(Mutex::new(InlineKeepAliveBucket::new_with_generation(
                    current_gen,
                )))
            }))
        };
        InlineBucketRef {
            bucket: &bucket,
            pool_generation: &self.generation,
        }
        .sync();
        bucket
    }
}

impl Drop for DnsConnPool {
    fn drop(&mut self) {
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
type CompioBucket = Rc<RefCell<RuntimeBucket<CompioStream>>>;

/// Thread-local Compio bucket handle paired with the owning [`DnsConnPool`]'s
/// atomic topology generation so every checkout, install, and keep-alive park
/// observes cross-thread `sync_generation` updates immediately.
#[cfg(feature = "compio")]
#[derive(Clone)]
struct CompioBucketHandle {
    bucket: CompioBucket,
    pool_generation: Arc<AtomicU64>,
}

#[cfg(feature = "compio")]
impl BucketAccess<CompioStream> for CompioBucketHandle {
    fn with_bucket<R>(&self, f: impl FnOnce(&mut RuntimeBucket<CompioStream>) -> R) -> R {
        let mut guard = self.bucket.borrow_mut();
        f(&mut guard)
    }

    fn clone_access(&self) -> Self {
        Self {
            bucket: Rc::clone(&self.bucket),
            pool_generation: Arc::clone(&self.pool_generation),
        }
    }

    fn sync_for_checkout(&self) {
        let target = self.pool_generation.load(Ordering::Acquire);
        let retired = self.bucket.borrow_mut().retire_for_generation(target);
        if let Some(retired) = retired {
            retired.retire_and_drop();
        }
    }
}

#[cfg(feature = "compio")]
struct CompioPoolEntry {
    resolver_id: u64,
    shutdown: Arc<ShutdownSignal>,
    runtime_scope: CompioRuntimeScope,
    bucket: CompioBucket,
}

#[cfg(feature = "compio")]
thread_local! {
    static COMPIO_POOLS: RefCell<Vec<CompioPoolEntry>> = const { RefCell::new(Vec::new()) };
}

#[cfg(feature = "compio")]
fn retire_compio_pools_for_generation(resolver_id: u64, target_generation: u64) {
    let matching: Vec<CompioBucket> = COMPIO_POOLS
        .try_with(|cell| {
            let Ok(entries) = cell.try_borrow() else {
                return Vec::new();
            };
            entries
                .iter()
                .filter(|e| e.resolver_id == resolver_id)
                .map(|e| Rc::clone(&e.bucket))
                .collect()
        })
        .unwrap_or_default();
    for bucket in matching {
        let retired = bucket
            .try_borrow_mut()
            .ok()
            .and_then(|mut b| b.retire_for_generation(target_generation));
        if let Some(retired) = retired {
            retired.retire_and_drop();
        }
    }
}

#[cfg(feature = "compio")]
fn compio_bucket(pool: &DnsConnPool) -> Option<(CompioRuntimeScope, CompioBucketHandle)> {
    let current_scope = CompioRuntimeScope::try_current()?;
    let resolver_id = pool.resolver_id;
    let current_gen = pool.generation.load(Ordering::Acquire);

    let (bucket, is_new, pruned) = COMPIO_POOLS.with(|cell| {
        let mut entries = cell.borrow_mut();
        let mut pruned = Vec::new();
        let mut idx = 0;
        while idx < entries.len() {
            if entries[idx].shutdown.is_triggered() {
                pruned.push(entries.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        if let Some(found) = entries.iter().find(|e| {
            e.resolver_id == resolver_id && e.runtime_scope.is_same_runtime(&current_scope)
        }) {
            return (Rc::clone(&found.bucket), false, pruned);
        }
        let fresh = Rc::new(RefCell::new(RuntimeBucket::new_with_generation(
            current_gen,
        )));
        entries.push(CompioPoolEntry {
            resolver_id,
            shutdown: Arc::clone(&pool.shutdown),
            runtime_scope: current_scope.clone(),
            bucket: Rc::clone(&fresh),
        });
        (fresh, true, pruned)
    });
    drop(pruned);

    let handle = CompioBucketHandle {
        bucket,
        pool_generation: Arc::clone(&pool.generation),
    };
    handle.sync_for_checkout();

    if is_new {
        // Spawn one lightweight sentinel on the current Compio runtime.
        // Because `CompioRuntimeScope` holds only a runtime `Waker` (never a
        // cloned runtime handle), dropping the owning runtime clears its
        // executor synchronously and drops this sentinel on this exact thread,
        // removing all buckets and sockets belonging to this runtime
        // immediately. Construct `CompioBucketSentinel` outside `async move`
        // so it lives in State 0 and runs `Drop` even if the spawned task is
        // dropped unpolled.
        struct CompioBucketSentinel {
            resolver_id: u64,
            runtime_scope: CompioRuntimeScope,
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
                                && e.runtime_scope.is_same_runtime(&self.runtime_scope)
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
            runtime_scope: current_scope.clone(),
        };
        let sub = sync::ShutdownSubscription::new(Arc::clone(&pool.shutdown));
        current_scope.spawn_local(async move {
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

    Some((current_scope, handle))
}

// ── Shared framed TCP/DoT helpers (deduplicated across Tokio/Smol/Compio) ───

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn retire_framed_handle(handle: Option<FramedMuxHandle>) {
    if let Some(conn) = handle {
        conn.retire();
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn retire_framed_entry(entry: Option<EvictedMuxEntry<FramedMuxHandle, Arc<DialSlot>>>) {
    if let Some(evicted) = entry {
        retire_framed_handle(evicted.conn);
        drop(evicted.dial);
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn acquire_framed_from_bucket<BucketStream, B>(
    bucket: &B,
    key: &FramedServerKey,
    config: DnsPoolConfig,
) -> (MuxAcquireDecision<FramedMuxHandle, Arc<DialSlot>>, u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    bucket.sync_for_checkout();
    let (outcome, generation) = bucket.with_bucket(|b| {
        let generation = b.generation;
        let outcome = b.framed.acquire(
            key,
            config.max_server_buckets,
            FramedMuxHandle::is_usable,
            || Arc::new(DialSlot::new()),
        );
        (outcome, generation)
    });
    retire_framed_handle(outcome.evicted_conn);
    retire_framed_entry(outcome.evicted_entry);
    (outcome.decision, generation)
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn clear_framed_dial<BucketStream, B>(bucket: &B, key: &FramedServerKey, slot_id: u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    let cleared = bucket.with_bucket(|b| b.framed.clear_dial_if(key, |d| d.id() == slot_id));
    drop(cleared);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn evict_framed_id<BucketStream, B>(bucket: &B, key: &FramedServerKey, conn_id: u64)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    let evicted = bucket.with_bucket(|b| b.framed.evict_conn_if(key, |c| c.id() == conn_id));
    retire_framed_handle(evicted);
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio", test))]
fn install_framed_handle<BucketStream, B>(
    bucket: &B,
    key: &FramedServerKey,
    handle: FramedMuxHandle,
    expected_generation: u64,
    config: DnsPoolConfig,
) -> PoolInstall
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    B: BucketAccess<BucketStream>,
{
    bucket.sync_for_checkout();
    let outcome = bucket.with_bucket(|b| {
        if b.generation != expected_generation {
            return Err(handle);
        }
        Ok(b.framed.install(
            key,
            handle,
            config.max_server_buckets,
            FramedMuxHandle::is_usable,
        ))
    });
    match outcome {
        Ok(outcome) => {
            retire_framed_handle(outcome.replaced_conn);
            retire_framed_entry(outcome.evicted_entry);
            PoolInstall::Installed
        }
        Err(stale_handle) => {
            drop(stale_handle);
            PoolInstall::Detached
        }
    }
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
    let mut policy = FramedAttemptPolicy::new();

    loop {
        let (decision, dial_generation) = acquire_framed_from_bucket(bucket, &key, config);
        let (handle, reuse, install) = match decision {
            MuxAcquireDecision::UseHandle(handle) => {
                (handle, ConnReuse::Reused, PoolInstall::Installed)
            }
            MuxAcquireDecision::WaitDial(slot) => match slot.wait().await {
                DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                #[cfg(feature = "doh")]
                DialOutcome::NegotiatedHttp1 => continue,
                DialOutcome::Failed(err) => return Err(err),
            },
            MuxAcquireDecision::LeadDial(slot) => {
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

                let (handle, install) = spawner.install_and_spawn(
                    stream,
                    bucket,
                    FramedInstallSpec {
                        key: &key,
                        expected_generation: dial_generation,
                        idle_timeout,
                        config,
                        shutdown: Arc::clone(shutdown),
                    },
                );
                guard.complete(DialOutcome::Ready);
                (handle, ConnReuse::Fresh, install)
            }
        };
        let _retire_if_detached =
            RetireFramedOnDrop((install == PoolInstall::Detached).then(|| handle.clone()));

        match handle.send_query(query.clone(), reuse).await {
            FramedSendOutcome::Reply(reply) => return Ok(reply),
            FramedSendOutcome::Failed { error, retry } => {
                evict_framed_id(bucket, &key, handle.id());
                match policy.on_failure(retry) {
                    FramedFailureAction::RetryPooled => continue,
                    FramedFailureAction::FallbackUnpooled => {
                        let mut stream = dial_fn().await?;
                        return framed_dns_exchange(&mut stream, &query).await;
                    }
                    FramedFailureAction::Fail => return Err(error),
                }
            }
        }
    }
}

// ── Shared DoH pooled orchestration (Tokio, Smol, Compio) ───────────────────

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
type DohAcquire<S, T> = DohAcquireDecision<
    PooledH2Handle,
    ActiveStreamGuard<T>,
    IdleH1Conn<TlsStream<S>>,
    Arc<DialSlot>,
>;

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn acquire_doh_from_bucket<S, T, B>(
    bucket: &B,
    key: &DohServerKey,
    config: DnsPoolConfig,
    policy: DohAcquirePolicy,
) -> (DohAcquire<S, T>, u64)
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<S>,
{
    bucket.sync_for_checkout();
    let (outcome, generation) = bucket.with_bucket(|b| {
        let generation = b.generation;
        let now = T::now();
        let outcome = b.doh.acquire(
            key,
            config.max_server_buckets,
            policy,
            DohAcquireHooks {
                is_h2_usable: PooledH2Handle::is_usable,
                try_acquire_h2: |h2: &PooledH2Handle| {
                    h2.try_acquire_stream::<T>(config.max_in_flight_per_conn)
                },
                is_h1_fresh: |h1: &IdleH1Conn<TlsStream<S>>| {
                    !h1.is_expired(now, config.encrypted_idle_timeout)
                },
                make_dial: || Arc::new(DialSlot::new()),
            },
        );
        (outcome, generation)
    });
    drop(outcome.discarded_h1);
    drop(outcome.evicted_h2);
    drop(outcome.evicted_entry);
    let decision = match outcome.decision {
        DohAcquireDecision::UseH2 {
            handle,
            permit: (guard, driver_waker),
        } => {
            if let Some(waker) = driver_waker {
                waker.wake();
            }
            DohAcquireDecision::UseH2 {
                handle,
                permit: guard,
            }
        }
        DohAcquireDecision::UseIdleH1(h1) => DohAcquireDecision::UseIdleH1(h1),
        DohAcquireDecision::WaitDial(slot) => DohAcquireDecision::WaitDial(slot),
        DohAcquireDecision::LeadDial(slot) => DohAcquireDecision::LeadDial(slot),
    };
    (decision, generation)
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
fn park_idle_h1<S, T, B>(
    bucket: &B,
    key: &DohServerKey,
    mut h1: IdleH1Conn<TlsStream<S>>,
    expected_generation: u64,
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
    bucket.sync_for_checkout();
    let outcome = bucket.with_bucket(|b| {
        if b.generation != expected_generation {
            return Err(h1);
        }
        let now = T::now();
        h1.touch(now);
        Ok(b.doh.park_idle_h1(
            key,
            h1,
            config.idle_limits(),
            PooledH2Handle::is_usable,
            |idle| !idle.is_expired(now, config.encrypted_idle_timeout),
        ))
    });
    match outcome {
        Ok(outcome) => {
            drop(outcome.evicted_h1);
            drop(outcome.evicted_entry);
        }
        Err(stale_h1) => drop(stale_h1),
    }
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
    let evicted_h2 = bucket.with_bucket(|b| b.doh.evict_h2_if(key, |h| h.id() == conn_id));
    drop(evicted_h2);
}

#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio", test)
))]
fn install_h2_handle<S, T, B>(
    bucket: &B,
    key: &DohServerKey,
    h2: PooledH2Handle,
    expected_generation: u64,
    config: DnsPoolConfig,
) -> PoolInstall
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<S>,
{
    bucket.sync_for_checkout();
    let outcome = bucket.with_bucket(|b| {
        if b.generation != expected_generation {
            return Err(h2);
        }
        let now = T::now();
        Ok(b.doh.install_h2(
            key,
            h2,
            config.max_server_buckets,
            PooledH2Handle::is_usable,
            |idle| !idle.is_expired(now, config.encrypted_idle_timeout),
        ))
    });
    match outcome {
        Ok(outcome) => {
            drop(outcome.replaced_h2);
            drop(outcome.evicted_entry);
            PoolInstall::Installed
        }
        Err(stale_h2) => {
            drop(stale_h2);
            PoolInstall::Detached
        }
    }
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
    let cleared = bucket.with_bucket(|b| b.doh.clear_dial_if(key, |d| d.id() == slot_id));
    drop(cleared);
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
        spec: PoolInstallSpec<'_, DohServerKey>,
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
    let mut policy = DohAttemptPolicy::new();

    loop {
        let (decision, dial_generation) =
            acquire_doh_from_bucket::<_, T, _>(bucket, &key, config, policy.acquire_policy());
        let (h2, active_guard, h2_reuse) = match decision {
            DohAcquireDecision::UseH2 {
                handle: h2,
                permit: active_guard,
            } => (h2, active_guard, ConnReuse::Reused),
            DohAcquireDecision::UseIdleH1(h1) => {
                match execute_doh_h1_reusable::<_, T>(h1, endpoint, packet, ConnReuse::Reused).await
                {
                    DohSendOutcome::Reply((reply, keep)) => {
                        if let Some(idle) = keep {
                            park_idle_h1::<_, T, _>(bucket, &key, idle, dial_generation, config);
                        }
                        return Ok(reply);
                    }
                    DohSendOutcome::Failed { error, retry, .. } => {
                        if policy.on_reused_h1_failure(retry) == RetryAction::Retry {
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
            DohAcquireDecision::WaitDial(slot) => match slot.wait().await {
                DialOutcome::Ready | DialOutcome::LeaderCanceled => continue,
                DialOutcome::NegotiatedHttp1 => {
                    policy.on_dial_negotiated_http1();
                    continue;
                }
                DialOutcome::Failed(err) => return Err(err),
            },
            DohAcquireDecision::LeadDial(slot) => {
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
                                PoolInstallSpec {
                                    key: &key,
                                    expected_generation: dial_generation,
                                    config,
                                    shutdown: Arc::clone(shutdown),
                                },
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
                        (h2, active_guard, ConnReuse::Fresh)
                    }
                    DohHttpVersion::Http1 => {
                        guard.complete(DialOutcome::NegotiatedHttp1);
                        let h1 = handshake_h1_conn::<_, T>(tls_stream).await?;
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
                            park_idle_h1::<_, T, _>(bucket, &key, idle, dial_generation, config);
                        }
                        return Ok(reply);
                    }
                }
            }
        };

        match send_doh_h2_request_with_guard::<T>(&h2, active_guard, endpoint, packet, h2_reuse)
            .await
        {
            DohSendOutcome::Reply(reply) => return Ok(reply),
            DohSendOutcome::Failed {
                error,
                retry,
                h2_conn,
            } => {
                let action = policy.on_h2_failure(retry, h2_conn);
                if action.eviction == ConnEviction::Evict {
                    evict_h2_id(bucket, &key, h2.id());
                }
                if action.retry == RetryAction::Retry {
                    continue;
                }
                return Err(error);
            }
        }
    }
}

// ── Runtime-isolated Spawner adapters & pooled protocol entrypoints ─────────

/// Pair a new [`FramedMuxHandle`] + [`FramedMuxDriver`] with bucket eviction
/// wiring and install the handle into `bucket` BEFORE the caller spawns
/// `driver.run()`.
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
fn create_and_install_framed_mux<BucketStream, S, T, B>(
    stream: S,
    bucket: &B,
    spec: FramedInstallSpec<'_>,
) -> (
    FramedMuxHandle,
    FramedMuxDriver<S, T, impl FnOnce(u64) + 'static>,
    PoolInstall,
)
where
    BucketStream: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
    T: DnsTransport,
    B: BucketAccess<BucketStream>,
{
    let evict_bucket = bucket.clone_access();
    let evict_key = spec.key.clone();
    let (handle, driver) = new_framed_mux::<S, T, _>(
        stream,
        spec.idle_timeout,
        spec.config.max_in_flight_per_conn,
        spec.shutdown,
        move |conn_id| evict_framed_id(&evict_bucket, &evict_key, conn_id),
    );
    let installed = install_framed_handle(
        bucket,
        spec.key,
        handle.clone(),
        spec.expected_generation,
        spec.config,
    );
    (handle, driver, installed)
}

/// Complete the HTTP/2 client handshake, claim the initial stream guard, wire
/// bucket eviction, and install the [`PooledH2Handle`] into `bucket` BEFORE the
/// caller spawns the returned background driver future.
#[cfg(all(
    feature = "doh",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
async fn handshake_and_install_doh_h2<T, B>(
    tls_stream: TlsStream<T::TcpStream>,
    bucket: &B,
    spec: PoolInstallSpec<'_, DohServerKey>,
) -> Result<
    (
        PooledH2Handle,
        ActiveStreamGuard<T>,
        impl Future<Output = ()> + 'static,
    ),
    DnsError,
>
where
    T: DnsTransport,
    B: BucketAccess<T::TcpStream>,
{
    let evict_bucket = bucket.clone_access();
    let evict_key = spec.key.clone();
    let (h2, driver) = handshake_pooled_h2::<_, T, _>(
        tls_stream,
        spec.config.encrypted_idle_timeout,
        spec.shutdown,
        move |conn_id| evict_h2_id(&evict_bucket, &evict_key, conn_id),
    )
    .await?;
    let active = h2.enter_initial_stream::<T>();
    // Intentionally discard `PoolInstall`: when detached on a stale
    // generation, the caller owns the sole `PooledH2Handle` (`H2KeepAlive`),
    // so dropping it after the in-flight query completes or cancels
    // automatically shuts down the background H2 driver.
    let _ = install_h2_handle::<_, T, _>(
        bucket,
        spec.key,
        h2.clone(),
        spec.expected_generation,
        spec.config,
    );
    Ok((h2, active, driver))
}

#[cfg(any(feature = "tokio", feature = "smol"))]
trait SendRuntimeSpawner {
    type Transport: DnsTransport<TcpStream: Send, Sleep: Send>;

    fn spawn<F: Future<Output = ()> + Send + 'static>(&self, future: F);
}

#[cfg(any(feature = "tokio", feature = "smol"))]
type SendStream<Sp> = <<Sp as SendRuntimeSpawner>::Transport as DnsTransport>::TcpStream;

#[cfg(any(feature = "tokio", feature = "smol"))]
type SendBucket<Sp> = SendBucketHandle<SendStream<Sp>>;

#[cfg(feature = "tokio")]
impl SendRuntimeSpawner for TokioRuntimeScope {
    type Transport = super::transport::TokioTransport;

    fn spawn<F: Future<Output = ()> + Send + 'static>(&self, future: F) {
        TokioRuntimeScope::spawn(self, future);
    }
}

#[cfg(feature = "smol")]
impl SendRuntimeSpawner for SmolRuntime {
    type Transport = super::transport::SmolTransport;

    fn spawn<F: Future<Output = ()> + Send + 'static>(&self, future: F) {
        <SmolRuntime as RuntimePoll>::spawn_send(future);
    }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
struct SendPoolSpawner<Sp: SendRuntimeSpawner>(Sp);

#[cfg(any(feature = "tokio", feature = "smol"))]
impl<Sp, S> FramedMuxSpawner<SendStream<Sp>, S, Sp::Transport> for SendPoolSpawner<Sp>
where
    Sp: SendRuntimeSpawner,
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    type Bucket = SendBucket<Sp>;

    fn install_and_spawn(
        &mut self,
        stream: S,
        bucket: &Self::Bucket,
        spec: FramedInstallSpec<'_>,
    ) -> (FramedMuxHandle, PoolInstall) {
        let (handle, driver, install) =
            create_and_install_framed_mux::<_, _, Sp::Transport, _>(stream, bucket, spec);
        self.0.spawn(driver.run());
        (handle, install)
    }
}

#[cfg(all(any(feature = "tokio", feature = "smol"), feature = "doh"))]
impl<Sp: SendRuntimeSpawner> DohH2Spawner<Sp::Transport> for SendPoolSpawner<Sp> {
    type Bucket = SendBucket<Sp>;

    async fn handshake_install_and_spawn(
        &self,
        tls_stream: TlsStream<SendStream<Sp>>,
        bucket: &Self::Bucket,
        spec: PoolInstallSpec<'_, DohServerKey>,
    ) -> Result<(PooledH2Handle, ActiveStreamGuard<Sp::Transport>), DnsError> {
        let (h2, active, driver) =
            handshake_and_install_doh_h2::<Sp::Transport, _>(tls_stream, bucket, spec).await?;
        self.0.spawn(driver);
        Ok((h2, active))
    }
}

// `DnsTransport::udp_send` and `udp_recv` intentionally omit `+ Send` on their
// RPITIT futures so `!Send` `CompioTransport` implements the same trait.
// Rust cannot prove `DoqMuxDriver::run()` / `Doh3MuxDriver::run()` is `Send`
// for a generic `T: DnsTransport`, so `QuicMuxSpawner` is monomorphized per
// concrete `Send` runtime spawner here.
#[cfg(all(
    any(feature = "tokio", feature = "smol"),
    any(feature = "doq", feature = "doh3")
))]
macro_rules! impl_send_quic_spawner {
    ($spawner:ty, $key:ty, $create_fn:ident) => {
        impl QuicMuxSpawner<SendStream<$spawner>, <$spawner as SendRuntimeSpawner>::Transport, $key>
            for SendPoolSpawner<$spawner>
        {
            type Bucket = SendBucket<$spawner>;

            fn install_and_spawn(
                &mut self,
                established: EstablishedDnsQuic<<$spawner as SendRuntimeSpawner>::Transport>,
                bucket: &Self::Bucket,
                spec: PoolInstallSpec<'_, $key>,
            ) -> (
                <$key as QuicPoolKey<SendStream<$spawner>>>::Handle,
                PoolInstall,
            ) {
                let (handle, driver, install) = $create_fn(established, bucket, spec);
                self.0.spawn(driver.run());
                (handle, install)
            }
        }
    };
}

#[cfg(all(feature = "tokio", feature = "doq"))]
impl_send_quic_spawner!(TokioRuntimeScope, DoqServerKey, create_and_install_doq_mux);

#[cfg(all(feature = "tokio", feature = "doh3"))]
impl_send_quic_spawner!(
    TokioRuntimeScope,
    Doh3ServerKey,
    create_and_install_doh3_mux
);

#[cfg(all(feature = "smol", feature = "doq"))]
impl_send_quic_spawner!(SmolRuntime, DoqServerKey, create_and_install_doq_mux);

#[cfg(all(feature = "smol", feature = "doh3"))]
impl_send_quic_spawner!(SmolRuntime, Doh3ServerKey, create_and_install_doh3_mux);

#[cfg(feature = "compio")]
struct CompioPoolSpawner(CompioRuntimeScope);

#[cfg(feature = "compio")]
impl<S> FramedMuxSpawner<CompioStream, S, super::transport::CompioTransport> for CompioPoolSpawner
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + 'static,
{
    type Bucket = CompioBucketHandle;

    fn install_and_spawn(
        &mut self,
        stream: S,
        bucket: &Self::Bucket,
        spec: FramedInstallSpec<'_>,
    ) -> (FramedMuxHandle, PoolInstall) {
        let (handle, driver, install) =
            create_and_install_framed_mux::<_, _, super::transport::CompioTransport, _>(
                stream, bucket, spec,
            );
        self.0.spawn_local(driver.run());
        (handle, install)
    }
}

#[cfg(all(feature = "compio", feature = "doh"))]
impl DohH2Spawner<super::transport::CompioTransport> for CompioPoolSpawner {
    type Bucket = CompioBucketHandle;

    async fn handshake_install_and_spawn(
        &self,
        tls_stream: TlsStream<CompioStream>,
        bucket: &Self::Bucket,
        spec: PoolInstallSpec<'_, DohServerKey>,
    ) -> Result<
        (
            PooledH2Handle,
            ActiveStreamGuard<super::transport::CompioTransport>,
        ),
        DnsError,
    > {
        let (h2, active, driver) = handshake_and_install_doh_h2::<
            super::transport::CompioTransport,
            _,
        >(tls_stream, bucket, spec)
        .await?;
        self.0.spawn_local(driver);
        Ok((h2, active))
    }
}

#[cfg(all(feature = "compio", feature = "doq"))]
impl QuicMuxSpawner<CompioStream, super::transport::CompioTransport, DoqServerKey>
    for CompioPoolSpawner
{
    type Bucket = CompioBucketHandle;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::CompioTransport>,
        bucket: &Self::Bucket,
        spec: PoolInstallSpec<'_, DoqServerKey>,
    ) -> (DoqMuxHandle, PoolInstall) {
        let (handle, driver, install) = create_and_install_doq_mux(established, bucket, spec);
        self.0.spawn_local(driver.run());
        (handle, install)
    }
}

#[cfg(all(feature = "compio", feature = "doh3"))]
impl QuicMuxSpawner<CompioStream, super::transport::CompioTransport, Doh3ServerKey>
    for CompioPoolSpawner
{
    type Bucket = CompioBucketHandle;

    fn install_and_spawn(
        &mut self,
        established: EstablishedDnsQuic<super::transport::CompioTransport>,
        bucket: &Self::Bucket,
        spec: PoolInstallSpec<'_, Doh3ServerKey>,
    ) -> (Doh3MuxHandle, PoolInstall) {
        let (handle, driver, install) = create_and_install_doh3_mux(established, bucket, spec);
        self.0.spawn_local(driver.run());
        (handle, install)
    }
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
async fn pooled_tcp_exchange<T, Spawner>(
    pool: &DnsConnPool,
    bucket: &Spawner::Bucket,
    server: SocketAddr,
    query: FramedDnsQuery,
    spawner: Spawner,
) -> Result<Vec<u8>, DnsError>
where
    T: DnsTransport,
    Spawner: FramedMuxSpawner<T::TcpStream, T::TcpStream, T>,
{
    let key = FramedServerKey {
        addr: server,
        tls_server_name: None,
    };
    execute_pooled_framed::<T::TcpStream, T::TcpStream, T, _, _, _>(
        bucket,
        key,
        query,
        pool.config.tcp_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move { T::tcp_connect(server).await.map_err(map_connect_error) },
        spawner,
    )
    .await
}

#[cfg(all(
    feature = "dot",
    any(feature = "tokio", feature = "smol", feature = "compio")
))]
async fn pooled_dot_exchange<T, Spawner>(
    pool: &DnsConnPool,
    bucket: &Spawner::Bucket,
    target: TlsPoolTarget<'_>,
    query: FramedDnsQuery,
    spawner: Spawner,
) -> Result<Vec<u8>, DnsError>
where
    T: DnsTransport,
    Spawner: FramedMuxSpawner<T::TcpStream, TlsStream<T::TcpStream>, T>,
{
    let key = FramedServerKey {
        addr: target.server,
        tls_server_name: Some(Arc::from(target.tls_server_name.as_str())),
    };
    execute_pooled_framed::<T::TcpStream, TlsStream<T::TcpStream>, T, _, _, _>(
        bucket,
        key,
        query,
        pool.config.encrypted_idle_timeout,
        pool.config,
        &pool.shutdown,
        || async move {
            let stream = connect_dns_tls::<T>(
                target.server,
                target.tls_server_name.to_pki_server_name(),
                target.tls_config.dot_client_config(),
            )
            .await?;
            verify_dot_alpn(stream.tls_connection().alpn_protocol())?;
            Ok(stream)
        },
        spawner,
    )
    .await
}

#[cfg(feature = "tokio")]
pub(super) async fn tokio_tcp_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let Some((scope, bucket)) = pool.tokio_bucket() else {
        return super::transport::TokioTransport::tcp_exchange(server, query).await;
    };
    pooled_tcp_exchange::<super::transport::TokioTransport, _>(
        pool,
        &bucket,
        server,
        query,
        SendPoolSpawner(scope),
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
    let Some((scope, bucket)) = pool.tokio_bucket() else {
        return super::dot::exchange_dot::<super::transport::TokioTransport>(
            server,
            tls_server_name,
            packet,
            tls_config,
        )
        .await;
    };
    pooled_dot_exchange::<super::transport::TokioTransport, _>(
        pool,
        &bucket,
        TlsPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        query,
        SendPoolSpawner(scope),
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
    let Some((scope, bucket)) = pool.tokio_bucket() else {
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
        SendPoolSpawner(scope),
    )
    .await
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
    let Some((scope, bucket)) = pool.tokio_bucket() else {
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
        TlsPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        framed,
        pool.config,
        &pool.shutdown,
        SendPoolSpawner(scope),
    )
    .await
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
    let Some((scope, bucket)) = pool.tokio_bucket() else {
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
        SendPoolSpawner(scope),
    )
    .await
}

#[cfg(feature = "smol")]
pub(super) async fn smol_tcp_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let bucket = pool.smol_bucket();
    pooled_tcp_exchange::<super::transport::SmolTransport, _>(
        pool,
        &bucket,
        server,
        query,
        SendPoolSpawner(SmolRuntime),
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
    let bucket = pool.smol_bucket();
    pooled_dot_exchange::<super::transport::SmolTransport, _>(
        pool,
        &bucket,
        TlsPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        query,
        SendPoolSpawner(SmolRuntime),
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
    let bucket = pool.smol_bucket();
    execute_pooled_doh::<super::transport::SmolTransport, _>(
        &bucket,
        server,
        endpoint,
        packet,
        tls_config,
        pool.config,
        &pool.shutdown,
        SendPoolSpawner(SmolRuntime),
    )
    .await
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
    let bucket = pool.smol_bucket();
    execute_pooled_doq::<SmolStream, super::transport::SmolTransport, _>(
        &bucket,
        TlsPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        framed,
        pool.config,
        &pool.shutdown,
        SendPoolSpawner(SmolRuntime),
    )
    .await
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
    let bucket = pool.smol_bucket();
    execute_pooled_doh3::<SmolStream, super::transport::SmolTransport, _>(
        &bucket,
        Doh3PoolTarget {
            server,
            endpoint,
            tls_config,
        },
        Bytes::copy_from_slice(packet),
        pool.config,
        &pool.shutdown,
        SendPoolSpawner(SmolRuntime),
    )
    .await
}

#[cfg(feature = "compio")]
pub(super) async fn compio_tcp_exchange(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let Some((scope, bucket)) = compio_bucket(pool) else {
        return super::transport::CompioTransport::tcp_exchange(server, query).await;
    };
    pooled_tcp_exchange::<super::transport::CompioTransport, _>(
        pool,
        &bucket,
        server,
        query,
        CompioPoolSpawner(scope),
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
    let Some((scope, bucket)) = compio_bucket(pool) else {
        return super::dot::exchange_dot::<super::transport::CompioTransport>(
            server,
            tls_server_name,
            packet,
            tls_config,
        )
        .await;
    };
    pooled_dot_exchange::<super::transport::CompioTransport, _>(
        pool,
        &bucket,
        TlsPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        query,
        CompioPoolSpawner(scope),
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
    let Some((scope, bucket)) = compio_bucket(pool) else {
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
        CompioPoolSpawner(scope),
    )
    .await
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
    let Some((scope, bucket)) = compio_bucket(pool) else {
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
        TlsPoolTarget {
            server,
            tls_server_name,
            tls_config,
        },
        framed,
        pool.config,
        &pool.shutdown,
        CompioPoolSpawner(scope),
    )
    .await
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
    let Some((scope, bucket)) = compio_bucket(pool) else {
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
        CompioPoolSpawner(scope),
    )
    .await
}

// ── Inline keep-alive reuse for AsyncIoTransport<R> (zero detached tasks) ────

#[derive(Clone, Copy)]
struct InlineBucketRef<'a> {
    bucket: &'a Mutex<InlineKeepAliveBucket<AsyncIoTcpStream>>,
    pool_generation: &'a AtomicU64,
}

impl InlineBucketRef<'_> {
    fn sync(self) {
        let target = self.pool_generation.load(Ordering::Acquire);
        let retired = self.bucket.lock().retire_for_generation(target);
        drop(retired);
    }
}

async fn execute_inline_framed<R, K, S, DialFut>(
    bucket_ref: InlineBucketRef<'_>,
    key: K,
    query: FramedDnsQuery,
    idle_timeout: Duration,
    config: DnsPoolConfig,
    mut select_idle: impl FnMut(
        &mut InlineKeepAliveBucket<AsyncIoTcpStream>,
    ) -> &mut IdlePoolBucket<K, S>,
    mut dial_fn: impl FnMut() -> DialFut,
) -> Result<Vec<u8>, DnsError>
where
    R: RuntimeCompletion,
    K: Eq + Hash + Clone,
    S: hyper::rt::Read + hyper::rt::Write + Unpin,
    DialFut: Future<Output = Result<S, DnsError>>,
{
    let mut policy = InlineKeepAliveAttemptPolicy::new();

    loop {
        bucket_ref.sync();
        let (reused, conn_generation) = {
            let mut b = bucket_ref.bucket.lock();
            let generation = b.generation;
            if policy.should_try_idle() {
                let now = R::now();
                let outcome = select_idle(&mut b).pop_fresh(&key, now, idle_timeout);
                drop(b);
                drop(outcome.discarded);
                (outcome.conn, generation)
            } else {
                (None, generation)
            }
        };

        let (mut stream, reuse) = match reused {
            Some(stream) => (stream, ConnReuse::Reused),
            None => (dial_fn().await?, ConnReuse::Fresh),
        };

        match framed_dns_exchange(&mut stream, &query).await {
            Ok(reply) => {
                if query.matches_reply_txid(&reply) {
                    bucket_ref.sync();
                    let evicted = {
                        let mut b = bucket_ref.bucket.lock();
                        if b.generation == conn_generation {
                            let now = R::now();
                            Ok(select_idle(&mut b).push(key, stream, now, config.idle_limits()))
                        } else {
                            Err(stream)
                        }
                    };
                    drop(evicted);
                } else {
                    drop(stream);
                }
                return Ok(reply);
            }
            Err(err) => {
                drop(stream);
                if policy.on_framed_failure(reuse, &err) == RetryAction::Retry {
                    continue;
                }
                return Err(err);
            }
        }
    }
}

pub(super) async fn async_io_tcp_exchange<R: RuntimeCompletion>(
    pool: &DnsConnPool,
    server: SocketAddr,
    query: FramedDnsQuery,
) -> Result<Vec<u8>, DnsError> {
    let bucket = pool.async_io_bucket::<R>();
    execute_inline_framed::<R, _, _, _>(
        InlineBucketRef {
            bucket: &bucket,
            pool_generation: &pool.generation,
        },
        server,
        query,
        pool.config.tcp_idle_timeout,
        pool.config,
        |b| &mut b.tcp_idle,
        || async move {
            AsyncIoTransport::<R>::tcp_connect(server)
                .await
                .map_err(map_connect_error)
        },
    )
    .await
}

#[cfg(feature = "dot")]
pub(super) async fn async_io_dot_exchange<R: RuntimeCompletion>(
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
    execute_inline_framed::<R, _, _, _>(
        InlineBucketRef {
            bucket: &bucket,
            pool_generation: &pool.generation,
        },
        key,
        query,
        pool.config.encrypted_idle_timeout,
        pool.config,
        |b| &mut b.dot_idle,
        || async move {
            let stream = connect_dns_tls::<AsyncIoTransport<R>>(
                server,
                tls_server_name.to_pki_server_name(),
                tls_config.dot_client_config(),
            )
            .await?;
            verify_dot_alpn(stream.tls_connection().alpn_protocol())?;
            Ok(stream)
        },
    )
    .await
}

#[cfg(feature = "doh")]
trait InlineDohIdleConn: Sized {
    fn is_reusable(&self, now: MonoTime, idle_timeout: Duration) -> bool;
    fn touch_idle(&mut self, now: MonoTime);
    fn idle_bucket_mut(
        bucket: &mut InlineKeepAliveBucket<AsyncIoTcpStream>,
    ) -> &mut IdlePoolBucket<DohServerKey, Self>;
}

#[cfg(feature = "doh")]
impl InlineDohIdleConn for IdleInlineH2Conn<TlsStream<AsyncIoTcpStream>> {
    fn is_reusable(&self, now: MonoTime, idle_timeout: Duration) -> bool {
        self.is_usable(now, idle_timeout)
    }

    fn touch_idle(&mut self, now: MonoTime) {
        self.touch(now);
    }

    fn idle_bucket_mut(
        bucket: &mut InlineKeepAliveBucket<AsyncIoTcpStream>,
    ) -> &mut IdlePoolBucket<DohServerKey, Self> {
        &mut bucket.doh_h2_idle
    }
}

#[cfg(feature = "doh")]
impl InlineDohIdleConn for IdleH1Conn<TlsStream<AsyncIoTcpStream>> {
    fn is_reusable(&self, now: MonoTime, idle_timeout: Duration) -> bool {
        !self.is_expired(now, idle_timeout)
    }

    fn touch_idle(&mut self, now: MonoTime) {
        self.touch(now);
    }

    fn idle_bucket_mut(
        bucket: &mut InlineKeepAliveBucket<AsyncIoTcpStream>,
    ) -> &mut IdlePoolBucket<DohServerKey, Self> {
        &mut bucket.doh_h1_idle
    }
}

#[cfg(feature = "doh")]
struct InlineDohPool<'a> {
    bucket_ref: InlineBucketRef<'a>,
    key: &'a DohServerKey,
    config: DnsPoolConfig,
}

#[cfg(feature = "doh")]
impl InlineDohPool<'_> {
    fn current_generation(&self) -> u64 {
        self.bucket_ref.sync();
        self.bucket_ref.bucket.lock().generation
    }

    fn pop<R: RuntimeCompletion, C: InlineDohIdleConn>(&self) -> (Option<C>, u64) {
        self.bucket_ref.sync();
        let (outcome, generation) = {
            let mut b = self.bucket_ref.bucket.lock();
            let generation = b.generation;
            let now = R::now();
            let outcome = C::idle_bucket_mut(&mut b).pop_usable(self.key, |conn, _| {
                conn.is_reusable(now, self.config.encrypted_idle_timeout)
            });
            (outcome, generation)
        };
        drop(outcome.discarded);
        (outcome.conn, generation)
    }

    fn handle_outcome<R: RuntimeCompletion, C: InlineDohIdleConn>(
        &self,
        outcome: DohSendOutcome<(DohExchangeReply, Option<C>)>,
        expected_generation: u64,
        policy: &mut InlineKeepAliveAttemptPolicy,
    ) -> ControlFlow<Result<DohExchangeReply, DnsError>> {
        match outcome {
            DohSendOutcome::Reply((reply, keep)) => {
                if let Some(mut idle) = keep {
                    self.bucket_ref.sync();
                    let evicted = {
                        let mut b = self.bucket_ref.bucket.lock();
                        if b.generation == expected_generation {
                            let now = R::now();
                            idle.touch_idle(now);
                            Ok(C::idle_bucket_mut(&mut b).push(
                                self.key.clone(),
                                idle,
                                now,
                                self.config.idle_limits(),
                            ))
                        } else {
                            Err(idle)
                        }
                    };
                    drop(evicted);
                }
                ControlFlow::Break(Ok(reply))
            }
            DohSendOutcome::Failed { error, retry, .. } => {
                if policy.on_doh_failure(retry) == RetryAction::Retry {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(Err(error))
                }
            }
        }
    }
}

#[cfg(feature = "doh")]
pub(super) async fn async_io_doh_exchange<R: RuntimeCompletion>(
    pool: &DnsConnPool,
    server: SocketAddr,
    endpoint: &ValidatedDohEndpoint,
    packet: &[u8],
    tls_config: &DnsTlsConfig,
) -> Result<DohExchangeReply, DnsError> {
    validate_doh_query_packet_len(packet)?;

    let bucket = pool.async_io_bucket::<R>();
    let key = DohServerKey::from_endpoint(server, endpoint);
    let doh_pool = InlineDohPool {
        bucket_ref: InlineBucketRef {
            bucket: &bucket,
            pool_generation: &pool.generation,
        },
        key: &key,
        config: pool.config,
    };
    let mut policy = InlineKeepAliveAttemptPolicy::new();

    loop {
        if policy.should_try_idle() {
            // 1. Prefer a reusable inline H2 connection if one is idle.
            let (h2_opt, h2_gen) =
                doh_pool.pop::<R, IdleInlineH2Conn<TlsStream<AsyncIoTcpStream>>>();
            if let Some(h2) = h2_opt {
                let outcome = execute_doh_inline_h2_reusable::<_, AsyncIoTransport<R>>(
                    h2,
                    endpoint,
                    packet,
                    ConnReuse::Reused,
                )
                .await;
                if let ControlFlow::Break(res) =
                    doh_pool.handle_outcome::<R, _>(outcome, h2_gen, &mut policy)
                {
                    return res;
                }
                continue;
            }

            // 2. Otherwise try an idle H1 keep-alive connection.
            let (h1_opt, h1_gen) = doh_pool.pop::<R, IdleH1Conn<TlsStream<AsyncIoTcpStream>>>();
            if let Some(h1) = h1_opt {
                let outcome = execute_doh_h1_reusable::<_, AsyncIoTransport<R>>(
                    h1,
                    endpoint,
                    packet,
                    ConnReuse::Reused,
                )
                .await;
                if let ControlFlow::Break(res) =
                    doh_pool.handle_outcome::<R, _>(outcome, h1_gen, &mut policy)
                {
                    return res;
                }
                continue;
            }
        }

        // 3. Dial fresh TLS + negotiate ALPN.
        let dial_generation = doh_pool.current_generation();
        let tls_stream = connect_dns_tls::<AsyncIoTransport<R>>(
            server,
            endpoint.tls_server_name.to_pki_server_name(),
            tls_config.doh_client_config(),
        )
        .await?;
        let version = verify_doh_alpn(tls_stream.tls_connection().alpn_protocol())?;
        match version {
            DohHttpVersion::Http2 => {
                let h2 = handshake_inline_h2::<_, AsyncIoTransport<R>>(tls_stream).await?;
                let outcome = execute_doh_inline_h2_reusable::<_, AsyncIoTransport<R>>(
                    h2,
                    endpoint,
                    packet,
                    ConnReuse::Fresh,
                )
                .await;
                if let ControlFlow::Break(res) =
                    doh_pool.handle_outcome::<R, _>(outcome, dial_generation, &mut policy)
                {
                    return res;
                }
            }
            DohHttpVersion::Http1 => {
                let h1 = handshake_h1_conn::<_, AsyncIoTransport<R>>(tls_stream).await?;
                let outcome = execute_doh_h1_reusable::<_, AsyncIoTransport<R>>(
                    h1,
                    endpoint,
                    packet,
                    ConnReuse::Fresh,
                )
                .await;
                if let ControlFlow::Break(res) =
                    doh_pool.handle_outcome::<R, _>(outcome, dial_generation, &mut policy)
                {
                    return res;
                }
            }
        }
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
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use parking_lot::Mutex;

    use super::framed::{FramedSendOutcome, new_framed_mux};
    use super::sync::{
        DialLeaderGuard, DialOutcome, DialSlot, ShutdownSignal, ShutdownSubscription, reply_channel,
    };
    use super::{ConnReuse, IdlePoolBucket, RetryDisposition};
    use crate::core::time::MonoTime;
    use crate::dns::DnsError;
    use crate::dns::driver::transport::{DnsTransport, FramedDnsQuery};
    use crate::dns::proto::pool::IdlePoolLimits;

    thread_local! {
        static DNS_POOL_CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }

    fn fuzz_now() -> MonoTime {
        DNS_POOL_CLOCK.with(Cell::get)
    }

    fn reset_clock() {
        DNS_POOL_CLOCK.with(|cell| cell.set(MonoTime::ZERO));
    }

    fn advance_clock(delta: Duration) {
        DNS_POOL_CLOCK.with(|cell| {
            cell.set(cell.get().saturating_add(delta));
        });
    }

    struct FuzzSleep(MonoTime);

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

        fn now() -> MonoTime {
            fuzz_now()
        }

        fn system_time() -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }

        fn sleep_until(deadline: MonoTime) -> Self::Sleep {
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

    fn make_framed_query(txid: u16, short_malformed: bool) -> Result<FramedDnsQuery, DnsError> {
        if short_malformed {
            return FramedDnsQuery::encode(&[0x01]);
        }
        let mut wire = vec![0u8; 12];
        wire[0..2].copy_from_slice(&txid.to_be_bytes());
        wire[2] = 0x01; // RD
        FramedDnsQuery::encode(&wire)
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
        let mut driver_fut = std::pin::pin!(driver.run());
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
                } => match make_framed_query(*txid, *short_malformed) {
                    Ok(q) if queries.len() < 12 => {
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
                                assert_eq!(error, DnsError::UnexpectedEof);
                                assert_eq!(retry, RetryDisposition::Retryable);
                                assert!(
                                    !handle.is_usable(),
                                    "immediate send_query failure must only happen on unusable handle"
                                );
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(error) => {
                        assert!(*short_malformed);
                        assert!(matches!(
                            error,
                            DnsError::Framing(crate::dns::DnsFramingKind::QueryFrameTooShort {
                                actual: 1
                            })
                        ));
                    }
                },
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

        // 2. IdlePoolBucket LRU + expiry invariants.
        let max_idle = max_idle_per_key.min(6);
        let max_b = max_buckets.clamp(1, 6);
        let limits = IdlePoolLimits {
            max_idle_per_key: max_idle,
            max_buckets: max_b,
        };
        let timeout = Duration::from_millis(idle_timeout_ms.clamp(1, 60_000));
        let mut idle_bucket: IdlePoolBucket<u8, u64> = IdlePoolBucket::new();

        for &op in idle_ops.iter().take(48) {
            match op {
                FuzzIdleOp::Push { key, conn } => {
                    let _evicted = idle_bucket.push(key % 8, conn, fuzz_now(), limits);
                }
                FuzzIdleOp::Pop { key } => {
                    let _outcome = idle_bucket.pop_fresh(&(key % 8), fuzz_now(), timeout);
                }
                FuzzIdleOp::Advance { ms } => {
                    advance_clock(Duration::from_millis(ms.min(120_000)));
                }
            }
            assert!(
                idle_bucket.len() <= max_b,
                "idle bucket exceeded max_buckets ({} > {max_b})",
                idle_bucket.len()
            );
            for k in 0..8u8 {
                assert!(
                    idle_bucket.idle_len(&k) <= max_idle,
                    "idle queue exceeded max_idle_per_key ({} > {max_idle})",
                    idle_bucket.idle_len(&k)
                );
            }
        }

        // 3. TXID reply matcher edge-case safety.
        if let Ok(sample_query) = FramedDnsQuery::encode(&[0x12, 0x34, 0x01, 0x00]) {
            let matched = sample_query.matches_reply_txid(raw_reply);
            let expected = raw_reply.len() >= 2 && raw_reply[0] == 0x12 && raw_reply[1] == 0x34;
            assert_eq!(matched, expected);
        }
    }
}

#[cfg(test)]
mod tests;
