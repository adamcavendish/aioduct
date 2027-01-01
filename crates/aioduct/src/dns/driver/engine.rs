//! Unified generic Sans-IO DNS driver loop parameterized over [`DnsTransport`].
//!
//! Drives ordinary lookups (`ResolveRequest`), streaming endpoint discovery
//! (`EndpointQuery`), and RFC 9460 / RFC 9461 SVCB / HTTPS service-binding
//! resolution (`ServiceBindingQuery`) through one inline, structured-concurrency
//! loop with zero internal `dyn Future` erasure. UDP exchanges and custom-runtime
//! fallback exchanges run with zero detached background tasks, while pooled
//! TCP, DoT, DoH HTTP/2, DoH3, and DoQ connections on built-in runtimes delegate
//! to runtime-scoped drivers inside [`super::pool`]. `rustc` automatically
//! derives `Send` for poll-based transports (`tokio`, `smol`, `async-io`) and
//! `!Send` for completion-based transports (`compio`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use event_listener::{Event, EventListener};
#[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio")))]
use futures_channel::oneshot;
use futures_core::Stream;
use parking_lot::Mutex;
use pin_project_lite::pin_project;

use super::GetrandomDnsRng;
use super::pool::DnsConnPool;
#[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
use super::tls::DnsTlsConfig;
use super::transport::{DnsTransport, FramedDnsQuery, IpFamily, UDP_RECV_BUF_LEN};
use crate::AioductError;
use crate::clock::MonoClock;
use crate::core::time::{MonoTime, Timeline, UnixTime};
use crate::dns::DnsError;
use crate::dns::addr_select::SourceAddressInfo;
#[cfg(any(feature = "doh", feature = "doh3"))]
use crate::dns::config::ValidatedDohEndpoint;
#[cfg(any(feature = "dot", feature = "doq"))]
use crate::dns::config::ValidatedTlsServerName;
use crate::dns::config::{CurrentSystemConfig, NameServer};
use crate::dns::machine::exchange::{LookupTime, QueryTransport, QueryTransportKind};
use crate::dns::machine::lookup::{
    ExchangeId, LookupAction, LookupEvent, LookupMachine, LookupMode, LookupResult, RouteProbeId,
    is_resolve_pre_query_protected, is_service_binding_pre_query_protected,
};
use crate::dns::mdns::{
    MDNS_IPV4_ADDR, MDNS_IPV6_ADDR, MDNS_MAX_RECV_BUF_LEN, MdnsInterfaceSnapshot, MdnsSourceScope,
};
#[cfg(any(feature = "doh", feature = "doh3"))]
use crate::dns::proto::doh::DohExchangeReply;
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
use crate::dns::proto::pool_conn::TimerDeadline;
use crate::dns::resolver::{DnsResolverState, ResolverClock};
use crate::dns::system_conf::mdns_if::enumerate_mdns_interfaces;
use crate::endpoint_discovery::service_binding::{ServiceBindingAnswer, ServiceBindingQuery};
use crate::endpoint_discovery::types::{EndpointAnswer, EndpointQuery, ResolveRequest};
use crate::runtime::time::poll_until_mono_deadline;

/// Maximum number of consecutive immediate UDP continuation / retry cycles
/// before cooperatively yielding back to the executor so a rapid burst of
/// spoofed or oversized UDP datagrams cannot starve sibling tasks on
/// single-threaded executors (`CompioRuntime`, `SmolRuntime`, `AsyncIoTransport`).
const MAX_CONSECUTIVE_UDP_CYCLES: u8 = 16;

/// Maximum number of consecutive kernel route probes executed in one poll
/// before cooperatively yielding back to the executor so very large multi-IP
/// answers cannot starve sibling tasks on single-threaded executors.
const MAX_CONSECUTIVE_ROUTE_PROBES: usize = 16;

/// Lifetime of a cached host multicast-interface snapshot before triggering a
/// fresh off-executor OS enumeration (`getifaddrs` / `GetAdaptersAddresses`).
const MDNS_INTERFACE_CACHE_TTL: Duration = Duration::from_secs(2);

/// Maximum follower retries inside [`MdnsInterfaceCache::get_or_refresh_with`]
/// if an earlier leader is cancelled before its off-executor work begins.
const MAX_MDNS_INTERFACE_REFRESH_ATTEMPTS: usize = 3;

/// Persistent-store clock handle (`Copy`, zero `Arc`) carried into
/// [`MdnsInterfaceCache::get_or_refresh`] and [`LookupClock`].
#[derive(Clone, Copy)]
enum StoreClock {
    Mono(MonoClock),
    #[cfg(any(test, feature = "__fuzz"))]
    Transport(Timeline),
}

impl StoreClock {
    #[inline]
    fn now<T: DnsTransport>(self) -> MonoTime {
        match self {
            Self::Mono(clock) => clock.now(),
            #[cfg(any(test, feature = "__fuzz"))]
            Self::Transport(timeline) => timeline.at(T::now()),
        }
    }
}

/// Paired execution and persistent-store clocks for one lookup driven on
/// transport `T`.
///
/// When `same_timeline` is `true` (`DnsResolver<R>` and test/fuzz
/// `TransportLazy` harnesses), [`Self::sample`] reads `T::now()` once and
/// returns `LookupTime::same(...)`. When `false` (`DnsResolver<SystemClock>`),
/// `execution` deadlines stay on the driving transport's clock while persistent
/// store state (`DnsCache`, `ServerTracker`, `SystemConfig`, `MdnsInterfaceCache`)
/// stays coherently anchored on `MonoClock::system()`.
#[derive(Clone, Copy)]
struct LookupClock {
    exec_timeline: Timeline,
    store: StoreClock,
    same_timeline: bool,
}

impl LookupClock {
    fn init<T: DnsTransport>(resolver_clock: &ResolverClock) -> (Self, MonoTime) {
        match resolver_clock {
            ResolverClock::System => {
                let exec_timeline = Timeline::new(T::now());
                let store_clock = MonoClock::system();
                (
                    Self {
                        exec_timeline,
                        store: StoreClock::Mono(store_clock),
                        same_timeline: false,
                    },
                    MonoTime::ZERO,
                )
            }
            ResolverClock::Runtime(once_clock) => {
                let (store_clock, maybe_timeline, store_now) = once_clock.resolve_with_timeline();
                if let Some(timeline) = maybe_timeline {
                    (
                        Self {
                            exec_timeline: timeline,
                            store: StoreClock::Mono(store_clock),
                            same_timeline: true,
                        },
                        store_now,
                    )
                } else {
                    let exec_timeline = Timeline::new(T::now());
                    (
                        Self {
                            exec_timeline,
                            store: StoreClock::Mono(store_clock),
                            same_timeline: false,
                        },
                        MonoTime::ZERO,
                    )
                }
            }
            #[cfg(any(test, feature = "__fuzz"))]
            ResolverClock::TransportLazy(lock) => {
                let instant = T::now();
                let timeline = *lock.get_or_init(|| Timeline::new(instant));
                let now = timeline.at(instant);
                (
                    Self {
                        exec_timeline: timeline,
                        store: StoreClock::Transport(timeline),
                        same_timeline: true,
                    },
                    now,
                )
            }
        }
    }

    #[inline]
    fn execution_now<T: DnsTransport>(self) -> MonoTime {
        self.exec_timeline.at(T::now())
    }

    #[inline]
    fn store_now<T: DnsTransport>(self) -> MonoTime {
        self.store.now::<T>()
    }

    #[inline]
    fn sample<T: DnsTransport>(self) -> LookupTime {
        if self.same_timeline {
            LookupTime::same(self.exec_timeline.at(T::now()))
        } else {
            LookupTime {
                execution: self.exec_timeline.at(T::now()),
                store: self.store.now::<T>(),
            }
        }
    }

    #[inline]
    const fn deadline(self, end: MonoTime) -> MonoDeadline {
        MonoDeadline::new(self.exec_timeline, end)
    }
}

#[derive(Default)]
struct MdnsInterfaceCacheState {
    snapshot: Option<Arc<MdnsInterfaceSnapshot>>,
    last_refreshed: Option<MonoTime>,
    in_flight: bool,
}

/// Short-TTL, single-flight, off-executor cache for host multicast interfaces
/// (`getifaddrs` / `GetAdaptersAddresses`).
///
/// Ensures mDNS interface discovery never blocks an async executor thread,
/// coalesces concurrent dual-stack (`A` + `AAAA`) cold refreshes into one OS
/// call using O(1) `event_listener::Event` notifications, and stays
/// cancellation-safe when an awaiting leader times out before or mid-call.
pub(crate) struct MdnsInterfaceCache {
    inner: Mutex<MdnsInterfaceCacheState>,
    notify: Event,
}

impl AsRef<Self> for MdnsInterfaceCache {
    fn as_ref(&self) -> &Self {
        self
    }
}

struct MdnsRefreshGuard<O: AsRef<MdnsInterfaceCache>> {
    owner: Weak<O>,
    started_at: MonoTime,
    completed: bool,
}

impl<O: AsRef<MdnsInterfaceCache>> Drop for MdnsRefreshGuard<O> {
    fn drop(&mut self) {
        if !self.completed
            && let Some(owner) = self.owner.upgrade()
        {
            let cache: &MdnsInterfaceCache = (*owner).as_ref();
            {
                let mut state = cache.inner.lock();
                state.in_flight = false;
            }
            cache.notify.notify(usize::MAX);
        }
    }
}

struct PendingMdnsRefresh<O: AsRef<MdnsInterfaceCache>> {
    inner: Option<(MdnsRefreshGuard<O>, Arc<MdnsInterfaceSnapshot>)>,
}

impl<O: AsRef<MdnsInterfaceCache>> PendingMdnsRefresh<O> {
    fn new(guard: MdnsRefreshGuard<O>, snapshot: Arc<MdnsInterfaceSnapshot>) -> Self {
        Self {
            inner: Some((guard, snapshot)),
        }
    }

    fn finish(mut self, completed_at: MonoTime) -> Arc<MdnsInterfaceSnapshot> {
        let Some((mut guard, snapshot)) = self.inner.take() else {
            return Arc::new(MdnsInterfaceSnapshot::default());
        };
        guard.completed = true;
        if let Some(owner) = guard.owner.upgrade() {
            (*owner)
                .as_ref()
                .finish_refresh(completed_at, Arc::clone(&snapshot));
        }
        snapshot
    }
}

impl<O: AsRef<MdnsInterfaceCache>> Drop for PendingMdnsRefresh<O> {
    fn drop(&mut self) {
        if let Some((mut guard, snapshot)) = self.inner.take() {
            guard.completed = true;
            if let Some(owner) = guard.owner.upgrade() {
                (*owner).as_ref().finish_refresh(guard.started_at, snapshot);
            }
        }
    }
}

impl MdnsInterfaceCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: Mutex::new(MdnsInterfaceCacheState::default()),
            notify: Event::new(),
        }
    }

    fn finish_refresh(&self, at: MonoTime, snapshot: Arc<MdnsInterfaceSnapshot>) {
        {
            let mut state = self.inner.lock();
            state.snapshot = Some(snapshot);
            state.last_refreshed = Some(at);
            state.in_flight = false;
        }
        self.notify.notify(usize::MAX);
    }

    fn fallback_snapshot(&self) -> Arc<MdnsInterfaceSnapshot> {
        self.inner
            .lock()
            .snapshot
            .clone()
            .unwrap_or_else(|| Arc::new(MdnsInterfaceSnapshot::default()))
    }

    async fn get_or_refresh<T: DnsTransport, O: AsRef<Self> + Send + Sync + 'static>(
        owner: &Arc<O>,
        deadline: MonoDeadline,
        store_clock: StoreClock,
    ) -> Option<Arc<MdnsInterfaceSnapshot>> {
        Self::get_or_refresh_with::<T, O>(owner, deadline, store_clock, enumerate_mdns_interfaces)
            .await
    }

    async fn get_or_refresh_with<T: DnsTransport, O: AsRef<Self> + Send + Sync + 'static>(
        owner: &Arc<O>,
        deadline: MonoDeadline,
        store_clock: StoreClock,
        loader: impl Fn() -> MdnsInterfaceSnapshot + Send + Sync + Clone + 'static,
    ) -> Option<Arc<MdnsInterfaceSnapshot>> {
        enum CacheAction<O: AsRef<MdnsInterfaceCache>> {
            Ready(Arc<MdnsInterfaceSnapshot>),
            Wait(EventListener),
            Refresh(MdnsRefreshGuard<O>),
        }

        let cache: &MdnsInterfaceCache = (**owner).as_ref();

        for _ in 0..MAX_MDNS_INTERFACE_REFRESH_ATTEMPTS {
            let action = {
                let mut state = cache.inner.lock();
                // Sample while holding `cache.inner` so a concurrent
                // `finish_refresh` establishes strict happens-before ordering
                // for `checked_duration_since`.
                let started_at = store_clock.now::<T>();
                if let (Some(snap), Some(refreshed)) = (&state.snapshot, state.last_refreshed)
                    && started_at
                        .checked_duration_since(refreshed)
                        .is_some_and(|age| age < MDNS_INTERFACE_CACHE_TTL)
                {
                    CacheAction::Ready(Arc::clone(snap))
                } else if state.in_flight {
                    if let Some(snap) = &state.snapshot {
                        CacheAction::Ready(Arc::clone(snap))
                    } else {
                        // Register the listener while holding `cache.inner` so a
                        // concurrent `finish_refresh` or `MdnsRefreshGuard::drop`
                        // notification can never be missed.
                        CacheAction::Wait(cache.notify.listen())
                    }
                } else {
                    state.in_flight = true;
                    CacheAction::Refresh(MdnsRefreshGuard {
                        owner: Arc::downgrade(owner),
                        started_at,
                        completed: false,
                    })
                }
            };

            match action {
                CacheAction::Ready(snap) => return Some(snap),
                CacheAction::Wait(listener) => {
                    deadline.race::<T, _>(listener).await?;
                    // Loop back to read the committed snapshot or promote a
                    // follower to leader if the earlier leader was cancelled
                    // before its off-executor closure started.
                }
                CacheAction::Refresh(guard) => {
                    let load = loader.clone();
                    #[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
                    let pending = deadline
                        .race::<T, _>(blocking::unblock(move || {
                            let snap = Arc::new(load());
                            PendingMdnsRefresh::new(guard, snap)
                        }))
                        .await?;

                    #[cfg(not(any(feature = "tokio", feature = "smol", feature = "compio")))]
                    let pending = {
                        let (tx, rx) = oneshot::channel();
                        let spawn = std::thread::Builder::new()
                            .name("aioduct-mdns-if".to_owned())
                            .spawn(move || {
                                let snap = Arc::new(load());
                                let _ = tx.send(PendingMdnsRefresh::new(guard, snap));
                            });
                        if spawn.is_err() {
                            return Some(cache.fallback_snapshot());
                        }
                        match deadline.race::<T, _>(rx).await? {
                            Ok(pending) => pending,
                            Err(_) => return Some(cache.fallback_snapshot()),
                        }
                    };

                    let completed_at = store_clock.now::<T>();
                    return Some(pending.finish(completed_at));
                }
            }
        }

        Some(cache.fallback_snapshot())
    }
}

/// Drive one ordinary hostname resolution lookup to completion on transport `T`.
pub(super) async fn run_resolve<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    request: ResolveRequest,
    protected_dns: Option<Arc<AtomicBool>>,
) -> Result<Vec<SocketAddr>, AioductError> {
    match drive_lookup_machine_inner::<T>(
        state,
        DriverMode::Resolve(request),
        None,
        GetrandomDnsRng::new(),
        protected_dns,
    )
    .await
    {
        DriverResult::Addresses(result) => result,
        _ => Err(AioductError::Internal {
            message: "DNS lookup completed without address result",
        }),
    }
}

/// Drive one RFC 9460 SVCB / HTTPS service-binding lookup to completion on
/// transport `T`.
pub(super) async fn run_service_binding<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    query: ServiceBindingQuery,
    protected_dns: Option<Arc<AtomicBool>>,
) -> Result<ServiceBindingAnswer, AioductError> {
    match drive_lookup_machine_inner::<T>(
        state,
        DriverMode::ServiceBinding(query),
        None,
        GetrandomDnsRng::new(),
        protected_dns,
    )
    .await
    {
        DriverResult::ServiceBinding(result) => result,
        _ => Err(AioductError::Internal {
            message: "DNS lookup completed without service-binding result",
        }),
    }
}

/// Drive one streaming endpoint discovery lookup inline on transport `T`.
///
/// The returned stream is always `Unpin`, drops active UDP and unpooled
/// exchange sockets immediately on drop (while pooled TCP/DoT/DoH connections
/// remain managed by [`DnsConnPool`] for reuse or idle/shutdown eviction), and
/// automatically derives `Send` whenever `T`'s sockets and futures are `Send`.
pub(super) fn drive_endpoints<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    query: EndpointQuery,
) -> impl Stream<Item = Result<EndpointAnswer, AioductError>> + Unpin {
    let output = Arc::new(Mutex::new(VecDeque::new()));
    let sink = InlineSink {
        output: Arc::clone(&output),
    };
    let producer = async move {
        let _ = drive_lookup_machine::<T>(state, DriverMode::Endpoints(query), Some(sink)).await;
    };
    InlineStream {
        output,
        producer: Some(Box::pin(producer)),
    }
}

enum DriverMode {
    Resolve(ResolveRequest),
    Endpoints(EndpointQuery),
    ServiceBinding(ServiceBindingQuery),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DriverKind {
    Resolve,
    Endpoints,
    ServiceBinding,
}

#[derive(Debug)]
enum DriverResult {
    Addresses(Result<Vec<SocketAddr>, AioductError>),
    Endpoints,
    ServiceBinding(Result<ServiceBindingAnswer, AioductError>),
}

impl DriverMode {
    const fn timeout(&self) -> Option<Duration> {
        match self {
            Self::Resolve(req) => req.timeout,
            Self::Endpoints(query) => query.timeout,
            Self::ServiceBinding(query) => query.timeout,
        }
    }

    const fn kind(&self) -> DriverKind {
        match self {
            Self::Resolve(_) => DriverKind::Resolve,
            Self::Endpoints(_) => DriverKind::Endpoints,
            Self::ServiceBinding(_) => DriverKind::ServiceBinding,
        }
    }

    fn into_lookup_mode(self) -> LookupMode {
        match self {
            Self::Resolve(ResolveRequest {
                host,
                port,
                address_family,
                timeout: _,
            }) => LookupMode::Resolve {
                host,
                port,
                address_family,
            },
            Self::Endpoints(EndpointQuery {
                host,
                port,
                address_family,
                selection,
                timeout: _,
            }) => LookupMode::Endpoints {
                host,
                port,
                address_family,
                selection,
            },
            Self::ServiceBinding(ServiceBindingQuery {
                host,
                port,
                scheme,
                timeout: _,
            }) => LookupMode::ServiceBinding { host, port, scheme },
        }
    }
}

// ── Inline single-task stream adapter (zero detached tasks, zero unsafe) ─────

struct InlineSink<Item> {
    output: Arc<Mutex<VecDeque<Item>>>,
}

impl<Item> InlineSink<Item> {
    async fn emit(&mut self, item: Item) {
        self.output.lock().push_back(item);
        YieldToStream { yielded: false }.await;
    }
}

/// Yields control back to [`InlineStream::poll_next`] immediately without
/// scheduling an extraneous executor wakeup because `poll_next` pops the
/// queued item and returns `Poll::Ready(Some(item))`.
struct YieldToStream {
    yielded: bool,
}

impl Future for YieldToStream {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            Poll::Pending
        }
    }
}

/// Cooperatively yields back to the async executor once, waking `cx.waker()`
/// so single-threaded executors can schedule sibling tasks between bursts of
/// ready UDP datagrams.
struct YieldToExecutor {
    yielded: bool,
}

impl YieldToExecutor {
    const fn new() -> Self {
        Self { yielded: false }
    }
}

impl Future for YieldToExecutor {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

struct InlineStream<Fut, Item> {
    output: Arc<Mutex<VecDeque<Item>>>,
    producer: Option<Pin<Box<Fut>>>,
}

impl<Fut, Item> Stream for InlineStream<Fut, Item>
where
    Fut: Future<Output = ()>,
{
    type Item = Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(item) = self.output.lock().pop_front() {
            return Poll::Ready(Some(item));
        }
        let Some(producer) = self.producer.as_mut() else {
            return Poll::Ready(None);
        };
        match producer.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.producer = None;
                Poll::Ready(self.output.lock().pop_front())
            }
            Poll::Pending => match self.output.lock().pop_front() {
                Some(item) => Poll::Ready(Some(item)),
                None => Poll::Pending,
            },
        }
    }
}

// ── Deadline timers parameterized over `DnsTransport` ────────────────────────

/// Anchored [`MonoTime`] deadline carried through driver exchange and route
/// probe steps so `timeline` and `end` stay paired without argument bloat.
#[derive(Clone, Copy, Debug)]
pub(super) struct MonoDeadline {
    timeline: Timeline,
    end: MonoTime,
}

impl MonoDeadline {
    pub(super) const fn new(timeline: Timeline, end: MonoTime) -> Self {
        Self { timeline, end }
    }

    fn is_expired<T: DnsTransport>(self) -> bool {
        self.timeline.at(T::now()) >= self.end
    }

    pub(super) const fn sleep<T: DnsTransport>(self) -> SleepUntilMono<T> {
        SleepUntilMono::new(self)
    }

    const fn race<T: DnsTransport, F: Future>(self, fut: F) -> RaceMonoDeadline<T, F> {
        RaceMonoDeadline {
            fut,
            timer: SleepUntilMono::new(self),
        }
    }
}

pin_project! {
    /// Sleep until a [`MonoDeadline`] on transport `T`, segmenting far-future
    /// waits at [`MAX_SLEEP_SEGMENT`](crate::runtime::time::MAX_SLEEP_SEGMENT),
    /// parking cleanly if unreachable on host `Instant`, and re-arming on early
    /// wakes.
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    pub(super) struct SleepUntilMono<T: DnsTransport> {
        deadline: MonoDeadline,
        #[pin]
        sleep: Option<T::Sleep>,
    }
}

impl<T: DnsTransport> SleepUntilMono<T> {
    const fn new(deadline: MonoDeadline) -> Self {
        Self {
            deadline,
            sleep: None,
        }
    }
}

impl<T: DnsTransport> Future for SleepUntilMono<T> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        poll_until_mono_deadline(
            T::now,
            T::sleep_until,
            this.deadline.timeline,
            this.deadline.end,
            this.sleep,
            cx,
        )
    }
}

/// Reusable armed monotonic sleep slot shared by pooled TCP/DoT, DoH, DoQ, and
/// DoH3 drivers.
///
/// Re-arms only when the target [`MonoTime`] deadline changes, clears itself
/// automatically on [`TimerDeadline::SaturatedPark`] or timer completion, and
/// never fires prematurely on an unreachable saturated deadline.
#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
pub(super) struct ArmedMonoSleep<T: DnsTransport> {
    armed: Option<(MonoTime, Pin<Box<SleepUntilMono<T>>>)>,
}

#[cfg(any(
    feature = "tokio",
    feature = "smol",
    feature = "compio",
    test,
    feature = "__fuzz"
))]
impl<T: DnsTransport> ArmedMonoSleep<T> {
    pub(super) fn new() -> Self {
        Self { armed: None }
    }

    pub(super) fn clear(&mut self) {
        self.armed = None;
    }

    pub(super) fn poll_deadline(
        &mut self,
        timeline: Timeline,
        deadline: TimerDeadline,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        let TimerDeadline::At(target_deadline) = deadline else {
            self.armed = None;
            return Poll::Pending;
        };
        let needs_reset = self
            .armed
            .as_ref()
            .is_none_or(|(armed_deadline, _)| *armed_deadline != target_deadline);
        if needs_reset {
            self.armed = Some((
                target_deadline,
                Box::pin(MonoDeadline::new(timeline, target_deadline).sleep::<T>()),
            ));
        }
        if let Some((_, sleep)) = self.armed.as_mut()
            && sleep.as_mut().poll(cx).is_ready()
        {
            self.armed = None;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

pin_project! {
    /// Race an operation future `F` against a [`MonoDeadline`] on transport
    /// `T`, returning `None` if `deadline` elapses first.
    #[must_use = "futures do nothing unless you `.await` or poll them"]
    struct RaceMonoDeadline<T: DnsTransport, F> {
        #[pin]
        fut: F,
        #[pin]
        timer: SleepUntilMono<T>,
    }
}

impl<T: DnsTransport, F: Future> Future for RaceMonoDeadline<T, F> {
    type Output = Option<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if this.timer.deadline.is_expired::<T>() {
            return Poll::Ready(None);
        }
        if let Poll::Ready(output) = this.fut.poll(cx) {
            return Poll::Ready(Some(output));
        }
        if this.timer.poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

// ── Concrete-typed sub-exchange step execution ───────────────────────────────

/// Returns `true` for Windows `WSAEMSGSIZE` (error code `10040`), which Windows
/// returns when a received UDP datagram exceeds the receive buffer instead of
/// truncating as Unix does.
fn is_udp_msgsize_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(10040)
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

struct MdnsSocketSlot<T: DnsTransport> {
    sock: T::UdpSocket,
    buf: Vec<u8>,
}

#[derive(Clone)]
struct MdnsListenContext {
    server_addr: SocketAddr,
    interfaces: Arc<MdnsInterfaceSnapshot>,
    source_scope: MdnsSourceScope,
    expected_port: u16,
    deadline: MonoDeadline,
}

enum ExchangeStep<T: DnsTransport> {
    /// Initial execution for a [`LookupAction::SendQuery`].
    Start {
        id: ExchangeId,
        server: NameServer,
        transport: QueryTransport,
        packet: Vec<u8>,
        deadline: MonoDeadline,
        store_clock: StoreClock,
    },
    /// Continue receiving on the same connected ephemeral UDP socket and owned
    /// buffer after [`LookupMachine`] silently ignored a spoofed or malformed
    /// UDP datagram (RFC 5452 §9.1).
    ContinueUdp {
        id: ExchangeId,
        server_addr: SocketAddr,
        sock: T::UdpSocket,
        buf: Vec<u8>,
        deadline: MonoDeadline,
    },
    /// Continue receiving on a single ephemeral mDNS socket and owned 9000-byte
    /// buffer without disturbing or cancelling the sibling IP family's pending
    /// `recv_from` operation (essential for completion-based `io_uring`/IOCP
    /// transports).
    ContinueMdns {
        id: ExchangeId,
        slot: MdnsSocketSlot<T>,
        ctx: MdnsListenContext,
    },
}

enum ExchangeStepOutcome<T: DnsTransport> {
    UdpPacket {
        id: ExchangeId,
        server_addr: SocketAddr,
        sock: T::UdpSocket,
        buf: Vec<u8>,
        len: usize,
        deadline: MonoDeadline,
    },
    /// Dual-stack mDNS transmission succeeded on both IPv4 and IPv6; install
    /// independent sibling receive steps sharing `id` so neither socket's
    /// in-flight `recv_from` is cancelled when the other receives packets.
    MdnsStarted {
        id: ExchangeId,
        v4: MdnsSocketSlot<T>,
        v6: MdnsSocketSlot<T>,
        ctx: MdnsListenContext,
    },
    MdnsPacket {
        id: ExchangeId,
        from: SocketAddr,
        scope_id: u32,
        slot: MdnsSocketSlot<T>,
        len: usize,
        ctx: MdnsListenContext,
    },
    StreamPacket {
        id: ExchangeId,
        from: SocketAddr,
        transport: QueryTransportKind,
        packet: Vec<u8>,
    },
    #[cfg(any(feature = "doh", feature = "doh3"))]
    DohPacket {
        id: ExchangeId,
        from: SocketAddr,
        transport: QueryTransportKind,
        packet: Vec<u8>,
        age_secs: u32,
    },
    Timeout {
        id: ExchangeId,
    },
    TransportError {
        id: ExchangeId,
        server: SocketAddr,
        transport: QueryTransportKind,
        error: DnsError,
    },
}

struct InFlightExchange<F> {
    id: ExchangeId,
    fut: Pin<Box<F>>,
}

struct InFlightRouteProbe<F> {
    id: RouteProbeId,
    fut: Pin<Box<F>>,
}

enum RouteProbeOutcome {
    Completed {
        id: RouteProbeId,
        sources: Vec<Option<SourceAddressInfo>>,
    },
    TimedOut,
}

enum DriverWake<T: DnsTransport> {
    Exchange(ExchangeStepOutcome<T>),
    RouteProbe(RouteProbeOutcome),
    OverallDeadline,
}

async fn run_route_probe<T: DnsTransport>(
    id: RouteProbeId,
    destinations: Vec<SocketAddr>,
    deadline: Option<MonoDeadline>,
) -> RouteProbeOutcome {
    // Re-probe kernel routes on every lookup (even DNS cache hits) so
    // destination ordering reflects live routing/source-address state with zero
    // staleness rather than caching pre-sorted lists.
    //= references/rfc/rfc6724.txt#section-8
    //# In any case, if the implementation uses cached and possibly stale
    //# information in its implementation of destination address selection or
    //# if the ordering of a cached list of destination addresses is possibly
    //# stale, then it MUST ensure that the destination address ordering
    //# returned to the application is no more than one second out of date.
    //
    // `LookupMachine` already deduplicates `destinations` with a single port
    // per lookup, so every destination IP is distinct; the outer driver loop
    // polls `overall_timer` concurrently so no inner per-address timer is needed.
    let mut sources = Vec::with_capacity(destinations.len());

    for (idx, dst) in destinations.into_iter().enumerate() {
        if idx > 0 && idx % MAX_CONSECUTIVE_ROUTE_PROBES == 0 {
            YieldToExecutor::new().await;
        }
        if deadline.is_some_and(MonoDeadline::is_expired::<T>) {
            return RouteProbeOutcome::TimedOut;
        }
        sources.push(T::probe_route(dst).await);
    }

    RouteProbeOutcome::Completed { id, sources }
}

async fn run_exchange_step<T: DnsTransport>(
    state: &Arc<DnsResolverState>,
    step: ExchangeStep<T>,
) -> ExchangeStepOutcome<T> {
    match step {
        ExchangeStep::Start {
            id,
            server,
            transport,
            packet,
            deadline,
            store_clock,
        } => match transport {
            QueryTransport::Udp => run_udp_start::<T>(id, server.addr, packet, deadline).await,
            QueryTransport::Tcp => {
                run_tcp_exchange::<T>(id, server.addr, packet, deadline, &state.pool).await
            }
            #[cfg(feature = "dot")]
            QueryTransport::DoT { tls_server_name } => {
                run_dot_exchange::<T>(
                    id,
                    server.addr,
                    tls_server_name,
                    packet,
                    deadline,
                    &state.tls,
                    &state.pool,
                )
                .await
            }
            #[cfg(not(feature = "dot"))]
            QueryTransport::DoT { .. } => ExchangeStepOutcome::TransportError {
                id,
                server: server.addr,
                transport: QueryTransportKind::DoT,
                error: DnsError::UnsupportedTransport,
            },
            #[cfg(feature = "doh")]
            QueryTransport::DoH { endpoint } => {
                run_doh_exchange::<T>(
                    id,
                    server.addr,
                    endpoint,
                    packet,
                    deadline,
                    &state.tls,
                    &state.pool,
                )
                .await
            }
            #[cfg(not(feature = "doh"))]
            QueryTransport::DoH { .. } => ExchangeStepOutcome::TransportError {
                id,
                server: server.addr,
                transport: QueryTransportKind::DoH,
                error: DnsError::UnsupportedTransport,
            },
            #[cfg(feature = "doh3")]
            QueryTransport::DoH3 { endpoint } => {
                run_doh3_exchange::<T>(
                    id,
                    server.addr,
                    endpoint,
                    packet,
                    deadline,
                    &state.tls,
                    &state.pool,
                )
                .await
            }
            #[cfg(not(feature = "doh3"))]
            QueryTransport::DoH3 { .. } => ExchangeStepOutcome::TransportError {
                id,
                server: server.addr,
                transport: QueryTransportKind::DoH3,
                error: DnsError::UnsupportedTransport,
            },
            QueryTransport::Mdns => {
                run_mdns_start::<T>(id, server.addr, packet, deadline, store_clock, state).await
            }
            #[cfg(feature = "doq")]
            QueryTransport::DoQ { tls_server_name } => {
                run_doq_exchange::<T>(
                    id,
                    server.addr,
                    tls_server_name,
                    packet,
                    deadline,
                    &state.tls,
                    &state.pool,
                )
                .await
            }
            #[cfg(not(feature = "doq"))]
            QueryTransport::DoQ { .. } => ExchangeStepOutcome::TransportError {
                id,
                server: server.addr,
                transport: QueryTransportKind::DoQ,
                error: DnsError::UnsupportedTransport,
            },
        },
        ExchangeStep::ContinueUdp {
            id,
            server_addr,
            sock,
            buf,
            deadline,
        } => recv_udp_once::<T>(id, server_addr, sock, buf, deadline).await,
        ExchangeStep::ContinueMdns { id, slot, ctx } => recv_mdns_socket::<T>(id, slot, ctx).await,
    }
}

async fn send_udp_retrying_eintr<T: DnsTransport>(
    sock: &T::UdpSocket,
    mut packet: Vec<u8>,
) -> io::Result<usize> {
    let mut retries: u8 = 0;
    loop {
        let (res, returned) = T::udp_send(sock, packet).await;
        packet = returned;
        match res {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                retries = retries.saturating_add(1);
                if retries >= MAX_CONSECUTIVE_UDP_CYCLES {
                    retries = 0;
                    YieldToExecutor::new().await;
                }
            }
            other => return other,
        }
    }
}

async fn recv_udp_resilient<T: DnsTransport>(
    sock: &T::UdpSocket,
    mut buf: Vec<u8>,
) -> (io::Result<usize>, Vec<u8>) {
    let mut retries: u8 = 0;
    loop {
        let (res, returned) = T::udp_recv(sock, buf).await;
        buf = returned;
        match res {
            Err(err) if err.kind() == io::ErrorKind::Interrupted || is_udp_msgsize_error(&err) => {
                retries = retries.saturating_add(1);
                if retries >= MAX_CONSECUTIVE_UDP_CYCLES {
                    retries = 0;
                    YieldToExecutor::new().await;
                }
            }
            other => return (other, buf),
        }
    }
}

/// Validates that an upstream name server target has both a concrete
/// (non-unspecified) IP address and a non-zero port before touching OS sockets,
/// avoiding platform-specific divergence where Unix silently routes `0.0.0.0`
/// to loopback while Windows returns `WSAEADDRNOTAVAIL`.
fn validate_server_target(server_addr: SocketAddr) -> Result<(), DnsError> {
    if server_addr.port() == 0 || server_addr.ip().to_canonical().is_unspecified() {
        return Err(DnsError::InvalidServerTarget {
            server: server_addr,
        });
    }
    Ok(())
}

async fn run_udp_start<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    packet: Vec<u8>,
    deadline: MonoDeadline,
) -> ExchangeStepOutcome<T> {
    if deadline.is_expired::<T>() {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::Udp,
            error,
        };
    }

    let sock = match deadline.race::<T, _>(T::udp_connect(server_addr)).await {
        Some(Ok(sock)) => sock,
        Some(Err(err)) => {
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Udp,
                error: DnsError::from_io(&err),
            };
        }
        None => return ExchangeStepOutcome::Timeout { id },
    };

    let expected_len = packet.len();
    match deadline
        .race::<T, _>(send_udp_retrying_eintr::<T>(&sock, packet))
        .await
    {
        Some(Ok(sent)) if sent == expected_len => {}
        Some(Ok(_)) => {
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Udp,
                error: DnsError::Io {
                    kind: io::ErrorKind::WriteZero,
                    os_code: None,
                    message: "short UDP datagram send".to_owned(),
                },
            };
        }
        Some(Err(err)) => {
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Udp,
                error: DnsError::from_io(&err),
            };
        }
        None => return ExchangeStepOutcome::Timeout { id },
    }

    let buf = Vec::with_capacity(UDP_RECV_BUF_LEN);
    recv_udp_once::<T>(id, server_addr, sock, buf, deadline).await
}

async fn recv_udp_once<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    sock: T::UdpSocket,
    buf: Vec<u8>,
    deadline: MonoDeadline,
) -> ExchangeStepOutcome<T> {
    if deadline.is_expired::<T>() {
        return ExchangeStepOutcome::Timeout { id };
    }

    match deadline
        .race::<T, _>(recv_udp_resilient::<T>(&sock, buf))
        .await
    {
        Some((Ok(len), buf)) => ExchangeStepOutcome::UdpPacket {
            id,
            server_addr,
            sock,
            buf,
            len,
            deadline,
        },
        Some((Err(err), _)) => ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::Udp,
            error: DnsError::from_io(&err),
        },
        None => ExchangeStepOutcome::Timeout { id },
    }
}

async fn send_mdns_to_retrying_eintr<T: DnsTransport>(
    sock: &T::UdpSocket,
    mut packet: Vec<u8>,
    target: SocketAddr,
) -> (io::Result<usize>, Vec<u8>) {
    let mut retries: u8 = 0;
    loop {
        let (res, returned) = T::mdns_send_to(sock, packet, target).await;
        packet = returned;
        match res {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                retries = retries.saturating_add(1);
                if retries >= MAX_CONSECUTIVE_UDP_CYCLES {
                    retries = 0;
                    YieldToExecutor::new().await;
                }
            }
            other => return (other, packet),
        }
    }
}

/// Transmit one RFC 6762 §5.1 one-shot mDNS query packet and begin receiving
/// unicast responses on the freshly bound ephemeral non-5353 UDP socket(s).
///
/// For standard link-local multicast targets (`224.0.0.251:5353` /
/// `[ff02::fb]:5353`), queries are transmitted concurrently on both IPv4 and
/// IPv6 across active multicast-capable local interfaces (RFC 6762 §§14, 20);
/// single-stack unavailability on one family never aborts the other.
async fn resolve_mdns_interfaces<
    T: DnsTransport,
    O: AsRef<MdnsInterfaceCache> + Send + Sync + 'static,
>(
    owner: &Arc<O>,
    deadline: MonoDeadline,
    store_clock: StoreClock,
) -> Option<Arc<MdnsInterfaceSnapshot>> {
    if let Some(override_snap) = T::mdns_interfaces_override() {
        return Some(Arc::new(override_snap));
    }
    MdnsInterfaceCache::get_or_refresh::<T, O>(owner, deadline, store_clock).await
}

async fn run_mdns_start<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    mut packet: Vec<u8>,
    deadline: MonoDeadline,
    store_clock: StoreClock,
    mdns_owner: &Arc<DnsResolverState>,
) -> ExchangeStepOutcome<T> {
    if deadline.is_expired::<T>() {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport: QueryTransportKind::Mdns,
            error,
        };
    }

    let expected_port = server_addr.port();

    if !server_addr.ip().is_multicast() {
        let family = IpFamily::from_addr(server_addr);
        let sock = match deadline.race::<T, _>(T::mdns_bind(family)).await {
            Some(Ok(sock)) => sock,
            Some(Err(err)) => {
                return ExchangeStepOutcome::TransportError {
                    id,
                    server: server_addr,
                    transport: QueryTransportKind::Mdns,
                    error: DnsError::from_io(&err),
                };
            }
            None => return ExchangeStepOutcome::Timeout { id },
        };
        let mut sent_any = false;
        let mut first_err: Option<io::Error> = None;
        if send_mdns_datagram::<T>(
            &sock,
            server_addr,
            &mut packet,
            deadline,
            &mut sent_any,
            &mut first_err,
        )
        .await
            == MdnsSendStep::TimedOut
        {
            return ExchangeStepOutcome::Timeout { id };
        }
        if !sent_any {
            let error = first_err.map_or_else(
                || DnsError::Io {
                    kind: io::ErrorKind::WriteZero,
                    os_code: None,
                    message: "short mDNS datagram send".to_owned(),
                },
                |err| DnsError::from_io(&err),
            );
            return ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Mdns,
                error,
            };
        }

        // Loopback test targets do not need host interface enumeration.
        let source_scope = if server_addr.ip().is_loopback() {
            MdnsSourceScope::Loopback
        } else {
            MdnsSourceScope::LocalLink
        };
        let interfaces = if source_scope == MdnsSourceScope::Loopback {
            Arc::new(MdnsInterfaceSnapshot::default())
        } else {
            let Some(snap) =
                resolve_mdns_interfaces::<T, _>(mdns_owner, deadline, store_clock).await
            else {
                return ExchangeStepOutcome::Timeout { id };
            };
            snap
        };
        let slot = MdnsSocketSlot {
            sock,
            buf: Vec::with_capacity(MDNS_MAX_RECV_BUF_LEN),
        };
        let ctx = MdnsListenContext {
            server_addr,
            interfaces,
            source_scope,
            expected_port,
            deadline,
        };
        return recv_mdns_socket::<T>(id, slot, ctx).await;
    }

    //= references/rfc/rfc6762.txt#section-20
    //# A dual-stack (v4/v6) host can participate in both ".local." zones,
    //# and should register its name(s) and perform its lookups both using
    //# IPv4 and IPv6.  This enables it to reach, and be reached by, both
    //# IPv4-only and IPv6-only hosts.
    let Some(interfaces) = resolve_mdns_interfaces::<T, _>(mdns_owner, deadline, store_clock).await
    else {
        return ExchangeStepOutcome::Timeout { id };
    };
    let mut first_err: Option<io::Error> = None;

    let v4_slot = match send_mdns_family::<T>(
        IpFamily::V4,
        &interfaces,
        expected_port,
        &mut packet,
        deadline,
        &mut first_err,
    )
    .await
    {
        MdnsFamilyStartOutcome::Ready(slot) => Some(slot),
        MdnsFamilyStartOutcome::Unavailable => None,
        MdnsFamilyStartOutcome::TimedOut => return ExchangeStepOutcome::Timeout { id },
    };

    let v6_slot = match send_mdns_family::<T>(
        IpFamily::V6,
        &interfaces,
        expected_port,
        &mut packet,
        deadline,
        &mut first_err,
    )
    .await
    {
        MdnsFamilyStartOutcome::Ready(slot) => Some(slot),
        MdnsFamilyStartOutcome::Unavailable => None,
        MdnsFamilyStartOutcome::TimedOut => return ExchangeStepOutcome::Timeout { id },
    };

    let _ = packet;
    let ctx = MdnsListenContext {
        server_addr,
        interfaces,
        source_scope: MdnsSourceScope::LocalLink,
        expected_port,
        deadline,
    };

    match (v4_slot, v6_slot) {
        (Some(v4), Some(v6)) => ExchangeStepOutcome::MdnsStarted { id, v4, v6, ctx },
        (Some(slot), None) | (None, Some(slot)) => recv_mdns_socket::<T>(id, slot, ctx).await,
        (None, None) => {
            let error = first_err.map_or_else(
                || DnsError::Io {
                    kind: io::ErrorKind::NetworkUnreachable,
                    os_code: None,
                    message: "no reachable IPv4 or IPv6 multicast interface for mDNS".to_owned(),
                },
                |err| DnsError::from_io(&err),
            );
            ExchangeStepOutcome::TransportError {
                id,
                server: server_addr,
                transport: QueryTransportKind::Mdns,
                error,
            }
        }
    }
}

enum MdnsFamilyStartOutcome<T: DnsTransport> {
    Ready(MdnsSocketSlot<T>),
    Unavailable,
    TimedOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MdnsSendStep {
    Continue,
    TimedOut,
}

async fn send_mdns_datagram<T: DnsTransport>(
    sock: &T::UdpSocket,
    target: SocketAddr,
    packet: &mut Vec<u8>,
    deadline: MonoDeadline,
    sent_any: &mut bool,
    first_err: &mut Option<io::Error>,
) -> MdnsSendStep {
    let expected_len = packet.len();
    let buf = mem::take(packet);
    match deadline
        .race::<T, _>(send_mdns_to_retrying_eintr::<T>(sock, buf, target))
        .await
    {
        None => MdnsSendStep::TimedOut,
        Some((Ok(sent), returned)) => {
            *packet = returned;
            if sent == expected_len {
                *sent_any = true;
            } else if first_err.is_none() {
                *first_err = Some(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short mDNS datagram send",
                ));
            }
            MdnsSendStep::Continue
        }
        Some((Err(err), returned)) => {
            *packet = returned;
            if first_err.is_none() {
                *first_err = Some(err);
            }
            MdnsSendStep::Continue
        }
    }
}

/// Bind one mDNS UDP socket for `family` and fan out `packet` across every
/// active multicast-capable local interface in that family.
async fn send_mdns_family<T: DnsTransport>(
    family: IpFamily,
    interfaces: &MdnsInterfaceSnapshot,
    expected_port: u16,
    packet: &mut Vec<u8>,
    deadline: MonoDeadline,
    first_err: &mut Option<io::Error>,
) -> MdnsFamilyStartOutcome<T> {
    let v4_egress = if family == IpFamily::V4 {
        let egress = interfaces.ipv4_egress_addrs();
        if egress.is_empty() {
            return MdnsFamilyStartOutcome::Unavailable;
        }
        Some(egress)
    } else {
        if interfaces.ipv6.is_empty() {
            return MdnsFamilyStartOutcome::Unavailable;
        }
        None
    };

    let sock = match deadline.race::<T, _>(T::mdns_bind(family)).await {
        None => return MdnsFamilyStartOutcome::TimedOut,
        Some(Err(err)) => {
            if first_err.is_none() {
                *first_err = Some(err);
            }
            return MdnsFamilyStartOutcome::Unavailable;
        }
        Some(Ok(sock)) => sock,
    };

    let target = match family {
        IpFamily::V4 => SocketAddr::new(MDNS_IPV4_ADDR.ip(), expected_port),
        IpFamily::V6 => SocketAddr::new(MDNS_IPV6_ADDR.ip(), expected_port),
    };
    let mut sent_any = false;

    if let Some(egress) = v4_egress {
        for iface_ip in egress {
            if let Err(err) = T::mdns_set_multicast_if_v4(&sock, iface_ip) {
                if first_err.is_none() {
                    *first_err = Some(err);
                }
                continue;
            }
            if send_mdns_datagram::<T>(&sock, target, packet, deadline, &mut sent_any, first_err)
                .await
                == MdnsSendStep::TimedOut
            {
                return MdnsFamilyStartOutcome::TimedOut;
            }
        }
    } else {
        let egress = interfaces.ipv6_egress_if_indices();
        if egress.is_empty() {
            // Non-empty `interfaces.ipv6` with no resolved non-zero `if_index`:
            // fall back to default-interface IPv6 multicast send.
            if send_mdns_datagram::<T>(&sock, target, packet, deadline, &mut sent_any, first_err)
                .await
                == MdnsSendStep::TimedOut
            {
                return MdnsFamilyStartOutcome::TimedOut;
            }
        } else {
            for if_index in egress {
                if let Err(err) = T::mdns_set_multicast_if_v6(&sock, if_index) {
                    if first_err.is_none() {
                        *first_err = Some(err);
                    }
                    continue;
                }
                if send_mdns_datagram::<T>(
                    &sock,
                    target,
                    packet,
                    deadline,
                    &mut sent_any,
                    first_err,
                )
                .await
                    == MdnsSendStep::TimedOut
                {
                    return MdnsFamilyStartOutcome::TimedOut;
                }
            }
        }
    }

    if sent_any {
        MdnsFamilyStartOutcome::Ready(MdnsSocketSlot {
            sock,
            buf: Vec::with_capacity(MDNS_MAX_RECV_BUF_LEN),
        })
    } else {
        MdnsFamilyStartOutcome::Unavailable
    }
}

fn is_transient_mdns_recv_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    ) || is_udp_msgsize_error(err)
}

async fn recv_mdns_socket<T: DnsTransport>(
    id: ExchangeId,
    mut slot: MdnsSocketSlot<T>,
    ctx: MdnsListenContext,
) -> ExchangeStepOutcome<T> {
    let mut ignored_cycles: u8 = 0;

    loop {
        if ctx.deadline.is_expired::<T>() {
            return ExchangeStepOutcome::Timeout { id };
        }

        let buf = mem::take(&mut slot.buf);
        let Some((res, returned_buf)) = ctx
            .deadline
            .race::<T, _>(T::mdns_recv_from(&slot.sock, buf))
            .await
        else {
            return ExchangeStepOutcome::Timeout { id };
        };
        slot.buf = returned_buf;

        match res {
            Ok((len, from)) => {
                let port_ok = from.port() == ctx.expected_port;
                let source_ok = ctx
                    .interfaces
                    .is_source_on_local_link(from, ctx.source_scope);
                if port_ok && source_ok {
                    let scope_id = ctx.interfaces.infer_scope_id(from);
                    return ExchangeStepOutcome::MdnsPacket {
                        id,
                        from,
                        scope_id,
                        slot,
                        len,
                        ctx,
                    };
                }
                // Silently discard off-link or non-5353 packets per RFC 6762
                // §§6, 11 while reusing the same socket and buffer.
                ignored_cycles = ignored_cycles.saturating_add(1);
                if ignored_cycles >= MAX_CONSECUTIVE_UDP_CYCLES {
                    ignored_cycles = 0;
                    YieldToExecutor::new().await;
                }
            }
            Err(err) if is_transient_mdns_recv_error(&err) => {
                ignored_cycles = ignored_cycles.saturating_add(1);
                if ignored_cycles >= MAX_CONSECUTIVE_UDP_CYCLES {
                    ignored_cycles = 0;
                    YieldToExecutor::new().await;
                }
            }
            Err(err) => {
                return ExchangeStepOutcome::TransportError {
                    id,
                    server: ctx.server_addr,
                    transport: QueryTransportKind::Mdns,
                    error: DnsError::from_io(&err),
                };
            }
        }
    }
}

async fn run_stream_exchange<T, Fut>(
    id: ExchangeId,
    server_addr: SocketAddr,
    transport: QueryTransportKind,
    deadline: MonoDeadline,
    exchange: impl FnOnce() -> Fut,
) -> ExchangeStepOutcome<T>
where
    T: DnsTransport,
    Fut: Future<Output = Result<Vec<u8>, DnsError>>,
{
    if deadline.is_expired::<T>() {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport,
            error,
        };
    }

    match deadline.race::<T, _>(exchange()).await {
        Some(Ok(packet)) => ExchangeStepOutcome::StreamPacket {
            id,
            from: server_addr,
            transport,
            packet,
        },
        Some(Err(error)) => ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport,
            error,
        },
        None => ExchangeStepOutcome::Timeout { id },
    }
}

async fn run_tcp_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    packet: Vec<u8>,
    deadline: MonoDeadline,
    pool: &DnsConnPool,
) -> ExchangeStepOutcome<T> {
    run_stream_exchange::<T, _>(
        id,
        server_addr,
        QueryTransportKind::Tcp,
        deadline,
        || async move {
            let query = FramedDnsQuery::encode(&packet)?;
            T::pooled_tcp_exchange(pool, server_addr, query).await
        },
    )
    .await
}

#[cfg(feature = "dot")]
async fn run_dot_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    tls_server_name: Arc<ValidatedTlsServerName>,
    packet: Vec<u8>,
    deadline: MonoDeadline,
    tls: &DnsTlsConfig,
    pool: &DnsConnPool,
) -> ExchangeStepOutcome<T> {
    run_stream_exchange::<T, _>(id, server_addr, QueryTransportKind::DoT, deadline, || {
        T::pooled_dot_exchange(pool, server_addr, &tls_server_name, &packet, tls)
    })
    .await
}

#[cfg(any(feature = "doh", feature = "doh3"))]
async fn run_doh_family_exchange<T, Fut>(
    id: ExchangeId,
    server_addr: SocketAddr,
    transport: QueryTransportKind,
    deadline: MonoDeadline,
    exchange: impl FnOnce() -> Fut,
) -> ExchangeStepOutcome<T>
where
    T: DnsTransport,
    Fut: Future<Output = Result<DohExchangeReply, DnsError>>,
{
    if deadline.is_expired::<T>() {
        return ExchangeStepOutcome::Timeout { id };
    }
    if let Err(error) = validate_server_target(server_addr) {
        return ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport,
            error,
        };
    }

    match deadline.race::<T, _>(exchange()).await {
        Some(Ok(reply)) => ExchangeStepOutcome::DohPacket {
            id,
            from: server_addr,
            transport,
            packet: reply.packet,
            age_secs: reply.age_secs,
        },
        Some(Err(error)) => ExchangeStepOutcome::TransportError {
            id,
            server: server_addr,
            transport,
            error,
        },
        None => ExchangeStepOutcome::Timeout { id },
    }
}

#[cfg(feature = "doh")]
async fn run_doh_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    endpoint: Arc<ValidatedDohEndpoint>,
    packet: Vec<u8>,
    deadline: MonoDeadline,
    tls: &DnsTlsConfig,
    pool: &DnsConnPool,
) -> ExchangeStepOutcome<T> {
    run_doh_family_exchange::<T, _>(id, server_addr, QueryTransportKind::DoH, deadline, || {
        T::pooled_doh_exchange(pool, server_addr, &endpoint, &packet, tls)
    })
    .await
}

#[cfg(feature = "doh3")]
async fn run_doh3_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    endpoint: Arc<ValidatedDohEndpoint>,
    packet: Vec<u8>,
    deadline: MonoDeadline,
    tls: &DnsTlsConfig,
    pool: &DnsConnPool,
) -> ExchangeStepOutcome<T> {
    run_doh_family_exchange::<T, _>(id, server_addr, QueryTransportKind::DoH3, deadline, || {
        T::pooled_doh3_exchange(pool, server_addr, &endpoint, &packet, tls)
    })
    .await
}

#[cfg(feature = "doq")]
async fn run_doq_exchange<T: DnsTransport>(
    id: ExchangeId,
    server_addr: SocketAddr,
    tls_server_name: Arc<ValidatedTlsServerName>,
    packet: Vec<u8>,
    deadline: MonoDeadline,
    tls: &DnsTlsConfig,
    pool: &DnsConnPool,
) -> ExchangeStepOutcome<T> {
    run_stream_exchange::<T, _>(id, server_addr, QueryTransportKind::DoQ, deadline, || {
        T::pooled_doq_exchange(pool, server_addr, &tls_server_name, &packet, tls)
    })
    .await
}

// ── Unified driver loop ──────────────────────────────────────────────────────

async fn finish_error(
    kind: DriverKind,
    err: AioductError,
    answer_sink: &mut Option<InlineSink<Result<EndpointAnswer, AioductError>>>,
) -> DriverResult {
    match kind {
        DriverKind::Endpoints => {
            if let Some(sink) = answer_sink.as_mut() {
                sink.emit(Err(err)).await;
            }
            DriverResult::Endpoints
        }
        DriverKind::Resolve => DriverResult::Addresses(Err(err)),
        DriverKind::ServiceBinding => DriverResult::ServiceBinding(Err(err)),
    }
}

async fn drive_lookup_machine<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    mode: DriverMode,
    answer_sink: Option<InlineSink<Result<EndpointAnswer, AioductError>>>,
) -> DriverResult {
    drive_lookup_machine_inner::<T>(state, mode, answer_sink, GetrandomDnsRng::new(), None).await
}

#[cfg(test)]
async fn drive_lookup_machine_with_rng<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    mode: DriverMode,
    answer_sink: Option<InlineSink<Result<EndpointAnswer, AioductError>>>,
    rng: GetrandomDnsRng,
) -> DriverResult {
    drive_lookup_machine_inner::<T>(state, mode, answer_sink, rng, None).await
}

fn latch_snapshot_protection(
    current: &CurrentSystemConfig,
    mode: &DriverMode,
    protected_dns: Option<&AtomicBool>,
) {
    let Some(flag) = protected_dns else {
        return;
    };
    let protected = match mode {
        DriverMode::Resolve(req) => {
            is_resolve_pre_query_protected(req, &current.snapshot, &current.view)
        }
        DriverMode::ServiceBinding(query) => {
            is_service_binding_pre_query_protected(query, &current.snapshot, &current.view)
        }
        DriverMode::Endpoints(_) => false,
    };
    if protected {
        flag.store(true, Ordering::Release);
    }
}

async fn drive_lookup_machine_inner<T: DnsTransport>(
    state: Arc<DnsResolverState>,
    mode: DriverMode,
    mut answer_sink: Option<InlineSink<Result<EndpointAnswer, AioductError>>>,
    mut rng: GetrandomDnsRng,
    protected_dns: Option<Arc<AtomicBool>>,
) -> DriverResult {
    // Latch route-scoped pre-query cryptographic protection up front so an
    // outer deadline expiring before or during `reload_if_needed` still fails
    // closed per RFC 9460 §3.1 without false positives from unrelated
    // split-DNS routes.
    let initial = state.system_config.current();
    latch_snapshot_protection(&initial, &mode, protected_dns.as_deref());
    drop(initial);

    let overall_timeout = mode.timeout();
    let kind = mode.kind();

    if overall_timeout.is_some_and(|timeout| timeout.is_zero()) {
        return finish_error(kind, AioductError::Timeout, &mut answer_sink).await;
    }

    let (lookup_clock, init_exec_now) = LookupClock::init::<T>(&state.clock);
    let overall_mono_deadline =
        overall_timeout.map(|timeout| lookup_clock.deadline(init_exec_now.saturating_add(timeout)));

    let reload_now = || lookup_clock.store_now::<T>();
    let current = match overall_mono_deadline {
        Some(dl) => {
            match dl
                .race::<T, _>(state.system_config.reload_if_needed(reload_now))
                .await
            {
                Some(current) => current,
                None => {
                    return finish_error(kind, AioductError::Timeout, &mut answer_sink).await;
                }
            }
        }
        None => state.system_config.reload_if_needed(reload_now).await,
    };

    latch_snapshot_protection(&current, &mode, protected_dns.as_deref());
    let dnssec_validating = current.snapshot.config.dnssec_validating();
    let protected_policy = current.snapshot.config.trust_ad() || dnssec_validating;
    let route_snapshot = protected_dns
        .as_ref()
        .map(|_| Arc::clone(&current.snapshot));

    // Refill OS entropy OUTSIDE `state.with_shared_state` so `getrandom::fill`
    // syscalls never execute while holding the shared `cache` + `tracker` locks.
    // Any OS entropy error is deferred inside `rng` and only surfaced if this
    // step actually draws entropy, so IP literals, `/etc/hosts`, cache hits,
    // and DoH (`id = 0`) still succeed cleanly.
    rng.prefill();

    let mut machine = LookupMachine::new(
        mode.into_lookup_mode(),
        overall_mono_deadline.map(|dl| dl.end),
        current,
        state.machine_config.clone(),
    );

    state.with_shared_state(|cache, tracker| {
        let start_time = lookup_clock.sample::<T>();
        let start_wall = sample_wall_time::<T>(dnssec_validating);
        machine.start(cache, tracker, &mut rng, start_time, start_wall);
    });

    let mut in_flight = Vec::new();
    let mut in_flight_probes = Vec::new();
    let mut overall_timer = overall_mono_deadline.map(|dl| Box::pin(dl.sleep::<T>()));
    let mut poll_cursor: usize = 0;
    let mut consecutive_udp_continues: u8 = 0;
    let mut last_candidate_epoch: u64 = 0;
    let mut emitted_any_endpoint = false;

    loop {
        if let Some(flag) = &protected_dns {
            let epoch = machine.candidate_epoch();
            if epoch != last_candidate_epoch {
                last_candidate_epoch = epoch;
                flag.store(machine.current_candidate_is_protected(), Ordering::Release);
            }
        }

        while let Some(action) = machine.poll_action() {
            match action {
                LookupAction::SendQuery {
                    id,
                    server,
                    transport,
                    packet,
                    deadline,
                } => {
                    if let Some(flag) = &protected_dns {
                        let is_mdns = matches!(transport, QueryTransport::Mdns);
                        let encrypted = matches!(
                            transport,
                            QueryTransport::DoT { .. }
                                | QueryTransport::DoH { .. }
                                | QueryTransport::DoH3 { .. }
                                | QueryTransport::DoQ { .. }
                        );
                        let route_protected = !is_mdns
                            && !protected_policy
                            && !encrypted
                            && route_snapshot.as_ref().is_some_and(|snapshot| {
                                crate::dns::wire::Name::decode_wire_uncompressed(
                                    &packet,
                                    12,
                                    packet.len(),
                                )
                                .is_ok_and(|(qname, _)| {
                                    snapshot.config.is_qname_route_protected(&qname)
                                })
                            });
                        if !is_mdns && (protected_policy || encrypted || route_protected) {
                            flag.store(true, Ordering::Release);
                        }
                    }
                    in_flight.push(InFlightExchange {
                        id,
                        fut: Box::pin(run_exchange_step::<T>(
                            &state,
                            ExchangeStep::Start {
                                id,
                                server,
                                transport,
                                packet,
                                deadline: lookup_clock.deadline(deadline),
                                store_clock: lookup_clock.store,
                            },
                        )),
                    });
                }
                LookupAction::CancelExchange { id } => {
                    in_flight.retain(|entry| entry.id != id);
                }
                LookupAction::ProbeRoutes { id, destinations } => {
                    in_flight_probes.push(InFlightRouteProbe {
                        id,
                        fut: Box::pin(run_route_probe::<T>(
                            id,
                            destinations,
                            overall_mono_deadline,
                        )),
                    });
                }
                LookupAction::CancelRouteProbe { id } => {
                    in_flight_probes.retain(|entry| entry.id != id);
                }
                LookupAction::EmitAnswer(answer) => {
                    consecutive_udp_continues = 0;
                    if overall_mono_deadline.is_some_and(MonoDeadline::is_expired::<T>) {
                        in_flight.clear();
                        in_flight_probes.clear();
                        if emitted_any_endpoint {
                            return DriverResult::Endpoints;
                        }
                        return finish_error(kind, AioductError::Timeout, &mut answer_sink).await;
                    }
                    if let Some(sink) = answer_sink.as_mut() {
                        emitted_any_endpoint = true;
                        sink.emit(Ok(answer.into_public_lazy(|| lookup_clock.store_now::<T>())))
                            .await;
                        // Re-check after resuming from consumer backpressure so
                        // subsequent queued `EmitAnswer` / `SendQuery` actions
                        // never run past `overall_mono_deadline`.
                        if overall_mono_deadline.is_some_and(MonoDeadline::is_expired::<T>) {
                            in_flight.clear();
                            in_flight_probes.clear();
                            return DriverResult::Endpoints;
                        }
                    }
                }
                LookupAction::Finish(result) => {
                    in_flight.clear();
                    in_flight_probes.clear();
                    match result {
                        LookupResult::Addresses(res) => return DriverResult::Addresses(res),
                        LookupResult::Endpoints(Ok(())) => return DriverResult::Endpoints,
                        LookupResult::Endpoints(Err(err)) => {
                            if let Some(sink) = answer_sink.as_mut() {
                                sink.emit(Err(err)).await;
                            }
                            return DriverResult::Endpoints;
                        }
                        LookupResult::ServiceBinding(res) => {
                            return DriverResult::ServiceBinding(res.map(|answer| {
                                answer.into_public_lazy(|| lookup_clock.store_now::<T>())
                            }));
                        }
                    }
                }
            }
        }

        if machine.is_complete() {
            in_flight.clear();
            in_flight_probes.clear();
            if kind == DriverKind::Endpoints {
                return DriverResult::Endpoints;
            }
            return finish_error(
                kind,
                AioductError::Internal {
                    message: "DNS lookup finished without producing an outcome",
                },
                &mut answer_sink,
            )
            .await;
        }

        if in_flight.is_empty() && in_flight_probes.is_empty() {
            let err: AioductError = io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "DNS lookup stalled with no active exchanges",
            )
            .into();
            return finish_error(kind, err, &mut answer_sink).await;
        }

        let wake = poll_fn(|cx| {
            if overall_mono_deadline.is_some_and(MonoDeadline::is_expired::<T>) {
                return Poll::Ready(DriverWake::OverallDeadline);
            }
            for idx in 0..in_flight_probes.len() {
                if let Some(entry) = in_flight_probes.get_mut(idx)
                    && let Poll::Ready(outcome) = entry.fut.as_mut().poll(cx)
                {
                    in_flight_probes.swap_remove(idx);
                    return Poll::Ready(DriverWake::RouteProbe(outcome));
                }
            }
            let len = in_flight.len();
            if len > 0 {
                let start = poll_cursor % len;
                poll_cursor = poll_cursor.wrapping_add(1);
                for offset in 0..len {
                    let idx = (start + offset) % len;
                    if let Some(entry) = in_flight.get_mut(idx)
                        && let Poll::Ready(outcome) = entry.fut.as_mut().poll(cx)
                    {
                        in_flight.swap_remove(idx);
                        return Poll::Ready(DriverWake::Exchange(outcome));
                    }
                }
            }
            if let Some(timer) = overall_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(DriverWake::OverallDeadline);
            }
            Poll::Pending
        })
        .await;

        if matches!(wake, DriverWake::Exchange(_)) {
            rng.prefill();
        }
        match wake {
            DriverWake::OverallDeadline | DriverWake::RouteProbe(RouteProbeOutcome::TimedOut) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    let exec_now = lookup_clock.execution_now::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    machine.handle_event(
                        LookupEvent::DeadlineExpired { now: exec_now },
                        cache,
                        tracker,
                        &mut rng,
                        event_wall,
                    );
                });
            }
            DriverWake::RouteProbe(RouteProbeOutcome::Completed { id, sources }) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    let event_now = lookup_clock.sample::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    machine.handle_event(
                        LookupEvent::RouteProbed {
                            id,
                            sources: &sources,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                        event_wall,
                    );
                });
            }
            DriverWake::Exchange(ExchangeStepOutcome::UdpPacket {
                id,
                server_addr,
                sock,
                buf,
                len,
                deadline,
            }) => {
                // `sock` is kernel-connected to `server_addr`, enforcing the
                // full 4-tuple `(local_ip, local_port, server_ip, server_port)`
                // before this point.
                let packet_slice = buf.get(..len).unwrap_or(&buf);
                state.with_shared_state(|cache, tracker| {
                    let event_now = lookup_clock.sample::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id,
                            from: server_addr,
                            transport: QueryTransportKind::Udp,
                            packet: packet_slice,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                        event_wall,
                    );
                });

                //= references/rfc/rfc5452.txt#section-9.1
                //# A mismatch and the response MUST be considered invalid.
                // If `LookupMachine` silently ignored a spoofed/mismatched or
                // malformed UDP datagram, `id` stays active: keep receiving on
                // the same connected UDP socket and owned buffer until deadline.
                if machine.is_exchange_active(id) {
                    in_flight.push(InFlightExchange {
                        id,
                        fut: Box::pin(run_exchange_step::<T>(
                            &state,
                            ExchangeStep::ContinueUdp {
                                id,
                                server_addr,
                                sock,
                                buf,
                                deadline,
                            },
                        )),
                    });
                    consecutive_udp_continues = consecutive_udp_continues.saturating_add(1);
                    if consecutive_udp_continues >= MAX_CONSECUTIVE_UDP_CYCLES {
                        consecutive_udp_continues = 0;
                        YieldToExecutor::new().await;
                    }
                } else {
                    consecutive_udp_continues = 0;
                }
                continue;
            }
            DriverWake::Exchange(ExchangeStepOutcome::MdnsStarted { id, v4, v6, ctx }) => {
                if machine.is_exchange_active(id) {
                    in_flight.push(InFlightExchange {
                        id,
                        fut: Box::pin(run_exchange_step::<T>(
                            &state,
                            ExchangeStep::ContinueMdns {
                                id,
                                slot: v4,
                                ctx: ctx.clone(),
                            },
                        )),
                    });
                    in_flight.push(InFlightExchange {
                        id,
                        fut: Box::pin(run_exchange_step::<T>(
                            &state,
                            ExchangeStep::ContinueMdns { id, slot: v6, ctx },
                        )),
                    });
                }
                continue;
            }
            DriverWake::Exchange(ExchangeStepOutcome::MdnsPacket {
                id,
                from,
                scope_id,
                slot,
                len,
                ctx,
            }) => {
                let packet_slice = slot.buf.get(..len).unwrap_or(&slot.buf);
                state.with_shared_state(|cache, tracker| {
                    let event_now = lookup_clock.sample::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    machine.handle_event(
                        LookupEvent::ExchangeMdnsResponse {
                            id,
                            from,
                            scope_id,
                            packet: packet_slice,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                        event_wall,
                    );
                });

                if machine.is_exchange_active(id) {
                    in_flight.push(InFlightExchange {
                        id,
                        fut: Box::pin(run_exchange_step::<T>(
                            &state,
                            ExchangeStep::ContinueMdns { id, slot, ctx },
                        )),
                    });
                    consecutive_udp_continues = consecutive_udp_continues.saturating_add(1);
                    if consecutive_udp_continues >= MAX_CONSECUTIVE_UDP_CYCLES {
                        consecutive_udp_continues = 0;
                        YieldToExecutor::new().await;
                    }
                } else {
                    // Drop any sibling dual-stack mDNS socket for the completed
                    // or advanced exchange immediately.
                    in_flight.retain(|entry| entry.id != id);
                    consecutive_udp_continues = 0;
                }
                continue;
            }
            DriverWake::Exchange(ExchangeStepOutcome::StreamPacket {
                id,
                from,
                transport,
                packet,
            }) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    let event_now = lookup_clock.sample::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    machine.handle_event(
                        LookupEvent::ExchangeResponse {
                            id,
                            from,
                            transport,
                            packet: &packet,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                        event_wall,
                    );
                });
            }
            #[cfg(any(feature = "doh", feature = "doh3"))]
            DriverWake::Exchange(ExchangeStepOutcome::DohPacket {
                id,
                from,
                transport,
                packet,
                age_secs,
            }) => {
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    let event_now = lookup_clock.sample::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    let event = if transport == QueryTransportKind::DoH3 {
                        LookupEvent::ExchangeDoh3Response {
                            id,
                            from,
                            packet: &packet,
                            age_secs,
                            now: event_now,
                        }
                    } else {
                        LookupEvent::ExchangeDohResponse {
                            id,
                            from,
                            packet: &packet,
                            age_secs,
                            now: event_now,
                        }
                    };
                    machine.handle_event(event, cache, tracker, &mut rng, event_wall);
                });
            }
            DriverWake::Exchange(ExchangeStepOutcome::Timeout { id }) => {
                // Drop any sibling dual-stack mDNS socket sharing `id` so only
                // one timeout is delivered for this exchange attempt.
                in_flight.retain(|entry| entry.id != id);
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    let event_now = lookup_clock.sample::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    machine.handle_event(
                        LookupEvent::ExchangeTimeout { id, now: event_now },
                        cache,
                        tracker,
                        &mut rng,
                        event_wall,
                    );
                });
            }
            DriverWake::Exchange(ExchangeStepOutcome::TransportError {
                id,
                server,
                transport,
                error,
            }) => {
                // If a sibling dual-stack mDNS socket is still actively
                // listening for `id`, drop only the failed socket and let the
                // healthy IP family continue.
                if transport == QueryTransportKind::Mdns
                    && in_flight.iter().any(|entry| entry.id == id)
                {
                    continue;
                }
                consecutive_udp_continues = 0;
                state.with_shared_state(|cache, tracker| {
                    let event_now = lookup_clock.sample::<T>();
                    let event_wall = sample_wall_time::<T>(dnssec_validating);
                    machine.handle_event(
                        LookupEvent::ExchangeTransportError {
                            id,
                            server,
                            transport,
                            error,
                            now: event_now,
                        },
                        cache,
                        tracker,
                        &mut rng,
                        event_wall,
                    );
                });
            }
        }
    }
}

fn sample_wall_time<T: DnsTransport>(dnssec_validating: bool) -> UnixTime {
    if dnssec_validating {
        UnixTime::from_system_time_saturating(T::system_time())
    } else {
        UnixTime::UNIX_EPOCH
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::pending;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket};
    use std::pin::pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use futures_util::StreamExt;

    use super::*;
    use crate::dns::DnssecValidationKind;
    use crate::dns::cache::{CacheEntryMeta, CacheKey, CacheScope, PositiveEntryInput};
    use crate::dns::config::{
        DnsConfig, DnssecPolicy, DnssecTrustAnchor, LookupSource, MdnsPolicy, NameServerProtocol,
        SystemConfigSnapshot,
    };
    use crate::dns::dnssec::MockDnssecCrypto;
    use crate::dns::driver::transport::{AsyncIoTcpStream, AsyncIoTransport, TestAsyncIoTransport};
    use crate::dns::hosts::HostsTable;
    use crate::dns::machine::lookup::LookupMachineConfig;
    use crate::dns::mdns::{Ipv4Subnet, Ipv6Prefix};
    use crate::dns::wire::{
        DNSKEY_FLAG_SEP, DNSKEY_FLAG_ZONE, DNSKEY_PROTOCOL_DNSSEC, DnsClass, DnskeyRecord, Header,
        Message, Name, NsecRecord, Opcode, Rcode, Rdata, Record, RecordType, RrsigRecord, SvcParam,
        SvcbRecord, WireMode, decode_message, encode_message, encode_rrsig_signed_data,
    };
    use crate::endpoint_discovery::types::{EndpointOutcome, EndpointSelection};
    use crate::runtime::RuntimeCompletion;
    use crate::runtime::fake::{FakeRuntime, FakeSleep};
    use crate::runtime::time::MAX_SLEEP_SEGMENT;
    use crate::{AddressFamily, EndpointDiscoveryErrorKind};

    struct CountingWaker(AtomicUsize);

    impl CountingWaker {
        fn new() -> Arc<Self> {
            Arc::new(Self(AtomicUsize::new(0)))
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn test_state(server_addr: SocketAddr) -> Arc<DnsResolverState> {
        let config = DnsConfig::from_name_servers([NameServer::udp(server_addr).unwrap()])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(2))
            .with_attempts(1)
            .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        DnsResolverState::from_snapshot_for_harness(snapshot, 0)
    }

    fn assert_rng_permanent_dns_error(err: &AioductError) {
        let expected = DnsError::from_getrandom(getrandom::Error::UNSUPPORTED);
        assert_eq!(
            err.dns(),
            Some(&expected),
            "expected structured AioductError::Dns(DnsError::Entropy), got {err:?}"
        );
        assert!(
            err.to_string().contains("DNS cryptographic RNG failed"),
            "expected DNS cryptographic RNG error, got {err:?}"
        );
        assert!(err.is_dns(), "RNG error must satisfy is_dns(): {err:?}");
        assert!(!err.is_timeout());
        assert!(!err.is_connect());
        assert_eq!(
            EndpointDiscoveryErrorKind::classify(err),
            EndpointDiscoveryErrorKind::Permanent,
            "RNG error must classify as Permanent (never Transient): {err:?}"
        );
    }

    #[test]
    fn rng_failure_fails_closed_before_sending_any_query() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let state = test_state(server.local_addr().unwrap());

        // Ordinary resolve fails closed with zero wire traffic.
        let res = smol::block_on(drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
            Arc::clone(&state),
            DriverMode::Resolve(
                ResolveRequest::new("rng-fail.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
            GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
        ));
        match res {
            DriverResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
            other => panic!("expected RNG failure, got {other:?}"),
        }

        // Endpoint discovery also emits the RNG error and sends zero wire traffic.
        let output = Arc::new(Mutex::new(VecDeque::new()));
        let sink = InlineSink {
            output: Arc::clone(&output),
        };
        let query = EndpointQuery {
            host: "rng-fail.test.".to_owned(),
            port: 443,
            address_family: AddressFamily::Ipv4Only,
            selection: EndpointSelection::Initial,
            timeout: Some(Duration::from_secs(2)),
        };
        let mut stream = InlineStream {
            output,
            producer: Some(Box::pin(async move {
                let _ = drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
                    state,
                    DriverMode::Endpoints(query),
                    Some(sink),
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                )
                .await;
            })),
        };
        smol::block_on(async {
            let item = stream.next().await.unwrap();
            match item {
                Err(err) => assert_rng_permanent_dns_error(&err),
                other => panic!("expected RNG failure from stream, got {other:?}"),
            }
            assert!(stream.next().await.is_none());
        });

        let mut buf = [0u8; 64];
        assert_eq!(
            server.recv_from(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "no DNS query bytes may be transmitted when OS RNG fails"
        );
    }

    #[test]
    fn invalid_server_targets_fail_deterministically_without_connecting() {
        // Defense-in-depth guard in the driver even if an internal caller
        // bypasses `NameServer::udp` / `NameServer::tcp` validation via
        // `NameServer::new`.
        for server in [
            NameServer::new("0.0.0.0:53".parse().unwrap(), NameServerProtocol::Udp),
            NameServer::new("127.0.0.1:0".parse().unwrap(), NameServerProtocol::Udp),
            NameServer::new("[::]:53".parse().unwrap(), NameServerProtocol::Udp),
            NameServer::new(
                "[::ffff:0.0.0.0]:53".parse().unwrap(),
                NameServerProtocol::Udp,
            ),
            NameServer::new("0.0.0.0:53".parse().unwrap(), NameServerProtocol::Tcp),
            NameServer::new("127.0.0.1:0".parse().unwrap(), NameServerProtocol::Tcp),
            NameServer::new(
                "[::ffff:0.0.0.0]:53".parse().unwrap(),
                NameServerProtocol::Tcp,
            ),
        ] {
            let config = DnsConfig::from_name_servers([server])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(2))
                .with_attempts(1)
                .with_cache_max_entries(0);
            let snapshot = SystemConfigSnapshot {
                config,
                hosts: Default::default(),
            };
            let state = DnsResolverState::from_snapshot_for_harness(snapshot, 0);

            let res = smol::block_on(drive_lookup_machine::<TestAsyncIoTransport>(
                state,
                DriverMode::Resolve(
                    ResolveRequest::new("invalid-target.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only),
                ),
                None,
            ));
            assert!(
                matches!(
                    res,
                    DriverResult::Addresses(Err(ref err))
                        if err.to_string().contains("invalid DNS name server target")
                ),
                "expected deterministic connect failure, got {res:?}"
            );
        }
    }

    #[test]
    fn mid_lookup_rng_failure_fails_closed_before_failover_query() {
        let primary = UdpSocket::bind("127.0.0.1:0").unwrap();
        let secondary = UdpSocket::bind("127.0.0.1:0").unwrap();
        primary.set_nonblocking(true).unwrap();
        secondary.set_nonblocking(true).unwrap();

        let config = DnsConfig::from_name_servers([
            NameServer::udp(primary.local_addr().unwrap()).unwrap(),
            NameServer::udp(secondary.local_addr().unwrap()).unwrap(),
        ])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_millis(200))
        .with_attempts(1)
        .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        let state = DnsResolverState::from_snapshot_for_harness(snapshot, 0);

        // First query draws 1x u16 TXID + 1x u64 0x20 word (2 calls), then
        // `Timeout` failover to `secondary` hits `UNSUPPORTED` before sending.
        let res = smol::block_on(drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
            state,
            DriverMode::Resolve(
                ResolveRequest::new("mid-fail.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
            GetrandomDnsRng::failing_after_calls(2, getrandom::Error::UNSUPPORTED),
        ));
        match res {
            DriverResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
            other => panic!("expected mid-lookup RNG failure, got {other:?}"),
        }

        let mut buf = [0u8; 512];
        assert!(
            primary.recv_from(&mut buf).is_ok(),
            "first query should have been transmitted before timeout"
        );
        assert_eq!(
            secondary.recv_from(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "secondary server must receive zero bytes after mid-lookup RNG failure"
        );
    }

    #[test]
    fn connected_udp_connection_refused_fails_over_fast_before_timeout() {
        let closed_addr = {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.local_addr().unwrap()
        };
        let secondary = UdpSocket::bind("127.0.0.1:0").unwrap();
        let secondary_addr = secondary.local_addr().unwrap();
        secondary
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let responder = std::thread::spawn(move || {
            let mut req = [0u8; 512];
            let (len, peer) = secondary.recv_from(&mut req).unwrap();
            // Echo a minimal NOERROR A=192.0.2.99 answer copying TXID & question.
            let mut reply = Vec::with_capacity(len + 16);
            reply.extend_from_slice(&req[..2]); // TXID
            reply.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
            reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
            reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
            // Walk question wire name + QTYPE + QCLASS.
            let mut pos = 12;
            while pos < len && req[pos] != 0 {
                pos += 1 + usize::from(req[pos]);
            }
            let qend = pos + 1 + 4;
            reply.extend_from_slice(&req[12..qend]);
            // Compressed pointer to offset 12, TYPE=A, CLASS=IN, TTL=60, RDLEN=4, 192.0.2.99
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 99]);
            secondary.send_to(&reply, peer).unwrap();
        });

        let config = DnsConfig::from_name_servers([
            NameServer::udp(closed_addr).unwrap(),
            NameServer::udp(secondary_addr).unwrap(),
        ])
        .with_lookup_order([LookupSource::Dns])
        .with_timeout(Duration::from_secs(5))
        .with_attempts(1)
        .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        let state = DnsResolverState::from_snapshot_for_harness(snapshot, 0);

        let started = Instant::now();
        let res = smol::block_on(drive_lookup_machine::<TestAsyncIoTransport>(
            state,
            DriverMode::Resolve(
                ResolveRequest::new("fast-failover.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
        ));
        let elapsed = started.elapsed();
        responder.join().unwrap();

        match res {
            DriverResult::Addresses(Ok(addrs)) => {
                assert_eq!(addrs, vec!["192.0.2.99:443".parse::<SocketAddr>().unwrap()]);
            }
            other => panic!("expected failover A record, got {other:?}"),
        }
        assert!(
            elapsed < Duration::from_secs(2),
            "connected UDP ECONNREFUSED should fail over immediately instead of waiting 5s timeout (took {elapsed:?})"
        );
    }

    // ── Single unified scripted transport for error/retry/timer paths ───────

    #[derive(Clone, Copy)]
    enum ScriptedSleepMode {
        FakeClock,
        ImmediateEarlyWake,
    }

    #[derive(Clone, Copy)]
    enum ScriptedConnectMode {
        Ok,
        Error,
        Hang,
    }

    #[derive(Clone, Copy)]
    enum ScriptedSendMode {
        ShortWrite,
        Error,
        Hang,
        RetryEintr,
    }

    #[derive(Clone, Copy)]
    struct ScriptedConfig {
        sleep: ScriptedSleepMode,
        connect: ScriptedConnectMode,
        send: ScriptedSendMode,
    }

    std::thread_local! {
        static SCRIPTED_CFG: std::cell::Cell<ScriptedConfig> = const {
            std::cell::Cell::new(ScriptedConfig {
                sleep: ScriptedSleepMode::FakeClock,
                connect: ScriptedConnectMode::Ok,
                send: ScriptedSendMode::RetryEintr,
            })
        };
    }

    fn with_scripted_cfg<T>(cfg: ScriptedConfig, f: impl FnOnce() -> T) -> T {
        struct Reset(ScriptedConfig);
        impl Drop for Reset {
            fn drop(&mut self) {
                SCRIPTED_CFG.with(|c| c.set(self.0));
            }
        }
        let _reset = Reset(SCRIPTED_CFG.with(|c| c.replace(cfg)));
        f()
    }

    enum ScriptedSleep {
        Fake(FakeSleep),
        Immediate,
    }

    impl Future for ScriptedSleep {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            match &mut *self {
                Self::Fake(timer) => Pin::new(timer).poll(cx),
                Self::Immediate => Poll::Ready(()),
            }
        }
    }

    struct ScriptedUdpSocket {
        send_mode: ScriptedSendMode,
        send_eintr_remaining: std::sync::atomic::AtomicU8,
        recv_eintr_remaining: std::sync::atomic::AtomicU8,
    }

    struct ScriptedTransport;

    impl DnsTransport for ScriptedTransport {
        type UdpSocket = ScriptedUdpSocket;
        type Sleep = ScriptedSleep;
        type TcpStream = AsyncIoTcpStream;

        fn now() -> Instant {
            FakeRuntime::now()
        }

        fn system_time() -> SystemTime {
            FakeRuntime::system_time()
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            match SCRIPTED_CFG.with(std::cell::Cell::get).sleep {
                ScriptedSleepMode::FakeClock => {
                    ScriptedSleep::Fake(FakeRuntime::sleep_until(deadline))
                }
                ScriptedSleepMode::ImmediateEarlyWake => ScriptedSleep::Immediate,
            }
        }

        async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
            let cfg = SCRIPTED_CFG.with(std::cell::Cell::get);
            match cfg.connect {
                ScriptedConnectMode::Ok => Ok(ScriptedUdpSocket {
                    send_mode: cfg.send,
                    send_eintr_remaining: std::sync::atomic::AtomicU8::new(
                        MAX_CONSECUTIVE_UDP_CYCLES,
                    ),
                    recv_eintr_remaining: std::sync::atomic::AtomicU8::new(
                        MAX_CONSECUTIVE_UDP_CYCLES,
                    ),
                }),
                ScriptedConnectMode::Error => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "udp connect denied",
                )),
                ScriptedConnectMode::Hang => std::future::pending().await,
            }
        }

        async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
            match sock.send_mode {
                ScriptedSendMode::ShortWrite => (Ok(packet.len().saturating_sub(1)), packet),
                ScriptedSendMode::Error => (
                    Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "net unreachable",
                    )),
                    packet,
                ),
                ScriptedSendMode::Hang => std::future::pending().await,
                ScriptedSendMode::RetryEintr => {
                    if sock
                        .send_eintr_remaining
                        .load(std::sync::atomic::Ordering::SeqCst)
                        > 0
                    {
                        sock.send_eintr_remaining
                            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                        return (
                            Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                            packet,
                        );
                    }
                    let len = packet.len();
                    (Ok(len), packet)
                }
            }
        }

        async fn udp_recv(
            sock: &Self::UdpSocket,
            mut buf: Vec<u8>,
        ) -> (io::Result<usize>, Vec<u8>) {
            if sock
                .recv_eintr_remaining
                .load(std::sync::atomic::Ordering::SeqCst)
                > 0
            {
                sock.recv_eintr_remaining
                    .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                return (
                    Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                    buf,
                );
            }
            buf.clear();
            buf.extend_from_slice(b"ok");
            (Ok(2), buf)
        }

        async fn tcp_exchange(
            _server: SocketAddr,
            _query: FramedDnsQuery,
        ) -> Result<Vec<u8>, DnsError> {
            std::future::pending().await
        }

        async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
            std::future::pending().await
        }
    }

    fn sample_exchange_id() -> ExchangeId {
        let state = test_state("127.0.0.1:5353".parse().unwrap());
        let current = state.system_config.current();
        let mut machine = LookupMachine::new(
            LookupMode::Resolve {
                host: "id.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
            },
            None,
            current,
            state.machine_config.clone(),
        );
        let mut rng = GetrandomDnsRng::new();
        state.with_shared_state(|cache, tracker| {
            machine.start(
                cache,
                tracker,
                &mut rng,
                LookupTime::same(MonoTime::ZERO),
                UnixTime::UNIX_EPOCH,
            );
        });
        let Some(LookupAction::SendQuery { id, .. }) = machine.poll_action() else {
            unreachable!("first action is SendQuery")
        };
        id
    }

    #[test]
    fn sleep_until_handles_past_deadline_early_wake_rearm_and_race_timeout() {
        FakeRuntime::enter(|rt| {
            // Advance virtual time slightly so `past` is strictly before `now`.
            rt.advance(Duration::from_millis(10));
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::ImmediateEarlyWake,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let mut cx = Context::from_waker(Waker::noop());
                    let timeline = Timeline::new(FakeRuntime::now());
                    // Already-elapsed deadline finishes immediately.
                    let past = MonoTime::ZERO.minus(Duration::from_millis(5));
                    assert!(
                        pin!(MonoDeadline::new(timeline, past).sleep::<ScriptedTransport>())
                            .poll(&mut cx)
                            .is_ready()
                    );

                    // Early-waking underlying timer re-arms and cooperatively yields
                    // until virtual clock passes `end` (zero busy-spin).
                    let end = FakeRuntime::now() + Duration::from_millis(10);
                    let mut sleep = pin!(
                        MonoDeadline::new(timeline, timeline.at(end)).sleep::<ScriptedTransport>()
                    );
                    assert!(sleep.as_mut().poll(&mut cx).is_pending());
                    rt.advance(Duration::from_millis(10));
                    assert!(sleep.as_mut().poll(&mut cx).is_ready());
                    assert!(FakeRuntime::now() >= end);
                },
            );

            // `MonoDeadline::race` returns `None` when FakeClock reaches deadline.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let timeline = Timeline::new(FakeRuntime::now());
                    let end = FakeRuntime::now() + Duration::from_secs(5);
                    let timed_out: Option<()> = rt.block_on(
                        MonoDeadline::new(timeline, timeline.at(end))
                            .race::<ScriptedTransport, _>(pending()),
                    );
                    assert!(timed_out.is_none());
                    assert_eq!(FakeRuntime::now(), end);
                    assert_eq!(rt.pending_timers(), 0);
                },
            );
        });
    }

    #[test]
    fn inline_stream_drains_buffered_items_and_returns_none_after_completion() {
        let output = Arc::new(Mutex::new(VecDeque::from([1u32, 2u32])));
        let mut stream = InlineStream {
            output,
            producer: Some(Box::pin(async {})),
        };
        smol::block_on(async {
            assert_eq!(stream.next().await, Some(1));
            assert_eq!(stream.next().await, Some(2));
            assert_eq!(stream.next().await, None);
            // Polling again after producer has completed stays `None`.
            assert_eq!(stream.next().await, None);
        });
    }

    #[test]
    fn unsupported_transports_return_unsupported_transport_error() {
        let id = sample_exchange_id();
        let server = NameServer::udp("127.0.0.1:5353".parse().unwrap()).unwrap();
        let timeline = Timeline::new(Instant::now());
        let deadline = MonoDeadline::new(timeline, MonoTime::ZERO.plus(Duration::from_secs(2)));
        let transports: Vec<QueryTransport> = vec![
            #[cfg(not(feature = "dot"))]
            QueryTransport::DoT {
                tls_server_name: Arc::new(
                    crate::dns::config::parse_tls_server_name("dns.example").unwrap(),
                ),
            },
            #[cfg(not(feature = "doh"))]
            QueryTransport::DoH {
                endpoint: Arc::new(
                    crate::dns::config::parse_doh_endpoint_url("https://dns.example/dns-query")
                        .unwrap(),
                ),
            },
            #[cfg(not(feature = "doq"))]
            QueryTransport::DoQ {
                tls_server_name: Arc::new(
                    crate::dns::config::parse_tls_server_name("dns.example").unwrap(),
                ),
            },
            #[cfg(not(feature = "doh3"))]
            QueryTransport::DoH3 {
                endpoint: Arc::new(
                    crate::dns::config::parse_doh_endpoint_url("https://dns.example/dns-query")
                        .unwrap(),
                ),
            },
        ];
        let state =
            DnsResolverState::from_snapshot_for_harness(SystemConfigSnapshot::default(), 16);
        smol::block_on(async {
            for transport in transports {
                let expected_kind = transport.kind();
                let outcome = run_exchange_step::<TestAsyncIoTransport>(
                    &state,
                    ExchangeStep::Start {
                        id,
                        server: server.clone(),
                        transport,
                        packet: vec![0u8; 12],
                        deadline,
                        store_clock: StoreClock::Transport(timeline),
                    },
                )
                .await;
                assert!(
                    matches!(
                        outcome,
                        ExchangeStepOutcome::TransportError {
                            transport: kind,
                            error: DnsError::UnsupportedTransport,
                            ..
                        } if kind == expected_kind
                    ),
                    "expected Unsupported for {expected_kind:?}"
                );
            }
        });
    }

    #[cfg(any(feature = "dot", feature = "doh", feature = "doq", feature = "doh3"))]
    #[test]
    fn encrypted_dns_step_guards_past_deadline_invalid_target_and_connect_timeout() {
        FakeRuntime::enter(|rt| {
            rt.advance(Duration::from_millis(10));
            let id = sample_exchange_id();
            let addr: SocketAddr = "127.0.0.1:8853".parse().unwrap();
            let invalid: SocketAddr = "0.0.0.0:8853".parse().unwrap();
            let timeline = Timeline::new(FakeRuntime::now());
            let past = MonoDeadline::new(
                timeline,
                timeline.at(FakeRuntime::now() - Duration::from_millis(5)),
            );
            let tls = DnsTlsConfig::default_lazy();
            let pool = DnsConnPool::new();

            rt.block_on(async {
                #[cfg(feature = "dot")]
                {
                    let dot_sni =
                        Arc::new(crate::dns::config::parse_tls_server_name("dns.example").unwrap());
                    assert!(matches!(
                        run_dot_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            Arc::clone(&dot_sni),
                            vec![0u8; 12],
                            past,
                            &tls,
                            &pool,
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert!(matches!(
                        run_dot_exchange::<ScriptedTransport>(
                            id,
                            invalid,
                            Arc::clone(&dot_sni),
                            vec![0u8; 12],
                            MonoDeadline::new(
                                timeline,
                                timeline.at(FakeRuntime::now() + Duration::from_secs(2)),
                            ),
                            &tls,
                            &pool,
                        )
                        .await,
                        ExchangeStepOutcome::TransportError {
                            transport: QueryTransportKind::DoT,
                            error: DnsError::InvalidServerTarget { .. },
                            ..
                        }
                    ));
                    let dot_deadline = FakeRuntime::now() + Duration::from_secs(3);
                    assert!(matches!(
                        run_dot_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            dot_sni,
                            vec![0u8; 12],
                            MonoDeadline::new(timeline, timeline.at(dot_deadline)),
                            &tls,
                            &pool,
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), dot_deadline);
                }

                #[cfg(feature = "doh")]
                {
                    let doh_ep = Arc::new(
                        crate::dns::config::parse_doh_endpoint_url("https://dns.example/dns-query")
                            .unwrap(),
                    );
                    assert!(matches!(
                        run_doh_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            Arc::clone(&doh_ep),
                            vec![0u8; 12],
                            past,
                            &tls,
                            &pool,
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert!(matches!(
                        run_doh_exchange::<ScriptedTransport>(
                            id,
                            invalid,
                            Arc::clone(&doh_ep),
                            vec![0u8; 12],
                            MonoDeadline::new(
                                timeline,
                                timeline.at(FakeRuntime::now() + Duration::from_secs(2)),
                            ),
                            &tls,
                            &pool,
                        )
                        .await,
                        ExchangeStepOutcome::TransportError {
                            transport: QueryTransportKind::DoH,
                            error: DnsError::InvalidServerTarget { .. },
                            ..
                        }
                    ));
                    let doh_deadline = FakeRuntime::now() + Duration::from_secs(3);
                    assert!(matches!(
                        run_doh_exchange::<ScriptedTransport>(
                            id,
                            addr,
                            doh_ep,
                            vec![0u8; 12],
                            MonoDeadline::new(timeline, timeline.at(doh_deadline)),
                            &tls,
                            &pool,
                        )
                        .await,
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), doh_deadline);
                }

                #[cfg(any(feature = "doq", feature = "doh3"))]
                {
                    struct SilentQuicTransport;
                    impl DnsTransport for SilentQuicTransport {
                        type UdpSocket = ();
                        type Sleep = crate::runtime::fake::FakeSleep;
                        type TcpStream = AsyncIoTcpStream;

                        fn now() -> Instant {
                            FakeRuntime::now()
                        }

                        fn system_time() -> SystemTime {
                            FakeRuntime::system_time()
                        }

                        fn sleep_until(deadline: Instant) -> Self::Sleep {
                            FakeRuntime::sleep_until(deadline)
                        }

                        async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
                            Ok(())
                        }

                        async fn udp_send(
                            _sock: &Self::UdpSocket,
                            packet: Vec<u8>,
                        ) -> (io::Result<usize>, Vec<u8>) {
                            let len = packet.len();
                            (Ok(len), packet)
                        }

                        async fn udp_recv(
                            _sock: &Self::UdpSocket,
                            _buf: Vec<u8>,
                        ) -> (io::Result<usize>, Vec<u8>) {
                            std::future::pending().await
                        }

                        async fn tcp_exchange(
                            _server: SocketAddr,
                            _query: FramedDnsQuery,
                        ) -> Result<Vec<u8>, DnsError> {
                            std::future::pending().await
                        }

                        async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
                            std::future::pending().await
                        }
                    }

                    #[cfg(feature = "doq")]
                    {
                        let doq_sni = Arc::new(
                            crate::dns::config::parse_tls_server_name("dns.example").unwrap(),
                        );
                        assert!(matches!(
                            run_doq_exchange::<SilentQuicTransport>(
                                id,
                                addr,
                                Arc::clone(&doq_sni),
                                vec![0u8; 12],
                                past,
                                &tls,
                                &pool,
                            )
                            .await,
                            ExchangeStepOutcome::Timeout { .. }
                        ));
                        assert!(matches!(
                            run_doq_exchange::<SilentQuicTransport>(
                                id,
                                invalid,
                                Arc::clone(&doq_sni),
                                vec![0u8; 12],
                                MonoDeadline::new(
                                    timeline,
                                    timeline.at(FakeRuntime::now() + Duration::from_secs(2)),
                                ),
                                &tls,
                                &pool,
                            )
                            .await,
                            ExchangeStepOutcome::TransportError {
                                transport: QueryTransportKind::DoQ,
                                error: DnsError::InvalidServerTarget { .. },
                                ..
                            }
                        ));
                        // Silent UDP peer under FakeRuntime drives QUIC Initial PTO timers
                        // strictly on FakeRuntime's virtual clock and expires at `doq_deadline`.
                        let doq_deadline = FakeRuntime::now() + Duration::from_secs(3);
                        assert!(matches!(
                            run_doq_exchange::<SilentQuicTransport>(
                                id,
                                addr,
                                doq_sni,
                                vec![0u8; 12],
                                MonoDeadline::new(timeline, timeline.at(doq_deadline)),
                                &tls,
                                &pool,
                            )
                            .await,
                            ExchangeStepOutcome::Timeout { .. }
                        ));
                        assert_eq!(FakeRuntime::now(), doq_deadline);
                    }

                    #[cfg(feature = "doh3")]
                    {
                        let doh3_ep = Arc::new(
                            crate::dns::config::parse_doh_endpoint_url(
                                "https://dns.example/dns-query",
                            )
                            .unwrap(),
                        );
                        assert!(matches!(
                            run_doh3_exchange::<SilentQuicTransport>(
                                id,
                                addr,
                                Arc::clone(&doh3_ep),
                                vec![0u8; 12],
                                past,
                                &tls,
                                &pool,
                            )
                            .await,
                            ExchangeStepOutcome::Timeout { .. }
                        ));
                        assert!(matches!(
                            run_doh3_exchange::<SilentQuicTransport>(
                                id,
                                invalid,
                                Arc::clone(&doh3_ep),
                                vec![0u8; 12],
                                MonoDeadline::new(
                                    timeline,
                                    timeline.at(FakeRuntime::now() + Duration::from_secs(2)),
                                ),
                                &tls,
                                &pool,
                            )
                            .await,
                            ExchangeStepOutcome::TransportError {
                                transport: QueryTransportKind::DoH3,
                                error: DnsError::InvalidServerTarget { .. },
                                ..
                            }
                        ));
                        let doh3_deadline = FakeRuntime::now() + Duration::from_secs(3);
                        assert!(matches!(
                            run_doh3_exchange::<SilentQuicTransport>(
                                id,
                                addr,
                                doh3_ep,
                                vec![0u8; 12],
                                MonoDeadline::new(timeline, timeline.at(doh3_deadline)),
                                &tls,
                                &pool,
                            )
                            .await,
                            ExchangeStepOutcome::Timeout { .. }
                        ));
                        assert_eq!(FakeRuntime::now(), doh3_deadline);
                    }
                }
            });
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn udp_and_tcp_step_error_retry_and_timeout_branches() {
        let id = sample_exchange_id();
        let addr: SocketAddr = "127.0.0.1:5353".parse().unwrap();

        let pool = DnsConnPool::new();
        // 1. Past deadlines short-circuit immediately on real TestAsyncIoTransport too.
        smol::block_on(async {
            let wall_timeline = Timeline::new(Instant::now());
            let wall_past = MonoDeadline::new(
                wall_timeline,
                MonoTime::ZERO.minus(Duration::from_millis(5)),
            );
            assert!(matches!(
                run_udp_start::<TestAsyncIoTransport>(id, addr, vec![1, 2, 3], wall_past).await,
                ExchangeStepOutcome::Timeout { .. }
            ));
            assert!(matches!(
                run_tcp_exchange::<TestAsyncIoTransport>(
                    id,
                    addr,
                    vec![1, 2, 3],
                    wall_past,
                    &pool,
                )
                .await,
                ExchangeStepOutcome::Timeout { .. }
            ));
        });

        FakeRuntime::enter(|rt| {
            rt.advance(Duration::from_millis(10));
            let timeline = Timeline::new(FakeRuntime::now());
            let past = MonoDeadline::new(
                timeline,
                timeline.at(FakeRuntime::now() - Duration::from_millis(5)),
            );
            let future = MonoDeadline::new(
                timeline,
                timeline.at(FakeRuntime::now() + Duration::from_secs(10)),
            );

            // Past deadline short-circuits on UDP continue as well.
            let dummy_sock = rt.block_on(ScriptedTransport::udp_connect(addr)).unwrap();
            assert!(matches!(
                rt.block_on(recv_udp_once::<ScriptedTransport>(
                    id,
                    addr,
                    dummy_sock,
                    Vec::new(),
                    past,
                )),
                ExchangeStepOutcome::Timeout { .. }
            ));

            // 2. UDP connect error and UDP connect timeout.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Error,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            future,
                        )),
                        ExchangeStepOutcome::TransportError {
                            error: DnsError::Io { .. },
                            ..
                        }
                    ));
                },
            );
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Hang,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let deadline = FakeRuntime::now() + Duration::from_secs(2);
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            MonoDeadline::new(timeline, timeline.at(deadline)),
                        )),
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), deadline);
                },
            );

            // 3. UDP short send, send error, and send timeout.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::ShortWrite,
                },
                || {
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            MonoDeadline::new(
                                timeline,
                                timeline.at(FakeRuntime::now() + Duration::from_secs(10)),
                            ),
                        )),
                        ExchangeStepOutcome::TransportError {
                            error: DnsError::Io {
                                kind: io::ErrorKind::WriteZero,
                                ..
                            },
                            ..
                        }
                    ));
                },
            );
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::Error,
                },
                || {
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            MonoDeadline::new(
                                timeline,
                                timeline.at(FakeRuntime::now() + Duration::from_secs(10)),
                            ),
                        )),
                        ExchangeStepOutcome::TransportError {
                            error: DnsError::Io { .. },
                            ..
                        }
                    ));
                },
            );
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::Hang,
                },
                || {
                    let deadline = FakeRuntime::now() + Duration::from_secs(2);
                    assert!(matches!(
                        rt.block_on(run_udp_start::<ScriptedTransport>(
                            id,
                            addr,
                            vec![1, 2, 3],
                            MonoDeadline::new(timeline, timeline.at(deadline)),
                        )),
                        ExchangeStepOutcome::Timeout { .. }
                    ));
                    assert_eq!(FakeRuntime::now(), deadline);
                },
            );

            // 4. UDP EINTR retry loop + cooperative yield on both send and recv.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let eintr_outcome = rt.block_on(run_udp_start::<ScriptedTransport>(
                        id,
                        addr,
                        vec![1, 2, 3, 4],
                        MonoDeadline::new(
                            timeline,
                            timeline.at(FakeRuntime::now() + Duration::from_secs(10)),
                        ),
                    ));
                    assert!(matches!(
                        eintr_outcome,
                        ExchangeStepOutcome::UdpPacket { len: 2, .. }
                    ));
                },
            );

            // 5. TCP oversized frame (>65535 bytes) yields Wire(MessageTooLarge), and
            //    pending TCP exchange hits deadline Timeout.
            assert!(matches!(
                rt.block_on(run_tcp_exchange::<ScriptedTransport>(
                    id,
                    addr,
                    vec![0u8; usize::from(u16::MAX) + 1],
                    MonoDeadline::new(
                        timeline,
                        timeline.at(FakeRuntime::now() + Duration::from_secs(10)),
                    ),
                    &pool,
                )),
                ExchangeStepOutcome::TransportError {
                    error: DnsError::Wire(crate::dns::DnsWireKind::MessageTooLarge { .. }),
                    ..
                }
            ));
            let tcp_deadline = FakeRuntime::now() + Duration::from_secs(3);
            assert!(matches!(
                rt.block_on(run_tcp_exchange::<ScriptedTransport>(
                    id,
                    addr,
                    vec![1, 2, 3, 4],
                    MonoDeadline::new(timeline, timeline.at(tcp_deadline)),
                    &pool,
                )),
                ExchangeStepOutcome::Timeout { .. }
            ));
            assert_eq!(FakeRuntime::now(), tcp_deadline);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn expired_overall_deadline_and_udp_tc_mid_lookup_rng_failure() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let state = test_state(silent.local_addr().unwrap());

        smol::block_on(async {
            // 1. Zero overall timeout on both Resolve and Endpoints fails immediately.
            let expired_resolve = drive_lookup_machine::<TestAsyncIoTransport>(
                Arc::clone(&state),
                DriverMode::Resolve(
                    ResolveRequest::new("expired.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only)
                        .with_timeout(Some(Duration::ZERO)),
                ),
                None,
            )
            .await;
            assert!(matches!(
                expired_resolve,
                DriverResult::Addresses(Err(AioductError::Timeout))
            ));

            let mut expired_stream = drive_endpoints::<TestAsyncIoTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "expired.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    timeout: Some(Duration::ZERO),
                },
            );
            assert!(matches!(
                expired_stream.next().await,
                Some(Err(AioductError::Timeout))
            ));
            assert!(expired_stream.next().await.is_none());

            // 2. Overall deadline expiring while a silent server exchange is in flight
            //    triggers `overall_timer` inside `poll_fn` on Endpoints mode.
            let mut timed_out_stream = drive_endpoints::<TestAsyncIoTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "slow.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    timeout: Some(Duration::from_millis(25)),
                },
            );
            assert!(matches!(
                timed_out_stream.next().await,
                Some(Err(AioductError::Timeout))
            ));
            assert!(timed_out_stream.next().await.is_none());
        });

        // 3. UDP TC=1 response triggers TCP fallback inside the UdpPacket event
        //    branch, where mid-lookup RNG failure must fail closed immediately
        //    without opening any TCP connection.
        let tc_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tc_addr = tc_udp.local_addr().unwrap();
        tc_udp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let responder = std::thread::spawn(move || {
            let mut req = [0u8; 512];
            let (len, peer) = tc_udp.recv_from(&mut req).unwrap();
            let mut reply = Vec::with_capacity(len);
            reply.extend_from_slice(&req[..2]); // TXID
            reply.extend_from_slice(&0x8380u16.to_be_bytes()); // QR=1, TC=1, RD=1, RA=1
            reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            reply.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
            reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
            reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
            let mut pos = 12;
            while pos < len && req[pos] != 0 {
                pos += 1 + usize::from(req[pos]);
            }
            reply.extend_from_slice(&req[12..pos + 1 + 4]);
            tc_udp.send_to(&reply, peer).unwrap();
        });

        let tc_state = test_state(tc_addr);
        let res = smol::block_on(drive_lookup_machine_with_rng::<TestAsyncIoTransport>(
            tc_state,
            DriverMode::Resolve(
                ResolveRequest::new("tc-rng-fail.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only),
            ),
            None,
            GetrandomDnsRng::failing_after_calls(2, getrandom::Error::UNSUPPORTED),
        ));
        responder.join().unwrap();
        match res {
            DriverResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
            other => panic!("expected RNG failure on TC=1 TCP fallback, got {other:?}"),
        }
    }

    #[test]
    fn fake_runtime_rng_failure_fails_closed_immediately_with_zero_packets_and_permanent_kind() {
        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            // `ScriptedConnectMode::Hang` would park forever if any UDP connect
            // were attempted; immediate return at `start` proves zero packets
            // and zero socket attempts occurred.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Hang,
                    send: ScriptedSendMode::Hang,
                },
                || {
                    let state = test_state("192.0.2.53:53".parse().unwrap());

                    // 1. Ordinary resolve fails immediately at `start` (zero virtual time elapsed).
                    let resolve_res =
                        rt.block_on(drive_lookup_machine_with_rng::<ScriptedTransport>(
                            Arc::clone(&state),
                            DriverMode::Resolve(
                                ResolveRequest::new("fake-rng-fail.test.", 443)
                                    .with_address_family(AddressFamily::Any),
                            ),
                            None,
                            GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                        ));
                    match resolve_res {
                        DriverResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
                        other => panic!("expected immediate RNG error, got {other:?}"),
                    }
                    assert_eq!(FakeRuntime::now(), start);
                    assert_eq!(rt.pending_timers(), 0);

                    // 2. Mid-step dual-stack failure (after AAAA draws 2 calls, A fails)
                    //    strips unsent AAAA query and fails closed immediately with zero packets.
                    let dual_res = rt.block_on(drive_lookup_machine_with_rng::<ScriptedTransport>(
                        Arc::clone(&state),
                        DriverMode::Resolve(
                            ResolveRequest::new("fake-rng-dual.test.", 443)
                                .with_address_family(AddressFamily::Any),
                        ),
                        None,
                        GetrandomDnsRng::failing_after_calls(2, getrandom::Error::UNSUPPORTED),
                    ));
                    match dual_res {
                        DriverResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
                        other => panic!("expected dual-stack mid-step RNG error, got {other:?}"),
                    }
                    assert_eq!(FakeRuntime::now(), start);
                    assert_eq!(rt.pending_timers(), 0);

                    // 3. Streaming endpoint discovery emits Permanent DNS error and terminates.
                    let output = Arc::new(Mutex::new(VecDeque::new()));
                    let sink = InlineSink {
                        output: Arc::clone(&output),
                    };
                    let query = EndpointQuery {
                        host: "fake-rng-ep.test.".to_owned(),
                        port: 443,
                        address_family: AddressFamily::Any,
                        selection: EndpointSelection::Initial,
                        timeout: Some(Duration::from_secs(5)),
                    };
                    let mut stream = InlineStream {
                        output,
                        producer: Some(Box::pin(async move {
                            let _ = drive_lookup_machine_with_rng::<ScriptedTransport>(
                                state,
                                DriverMode::Endpoints(query),
                                Some(sink),
                                GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                            )
                            .await;
                        })),
                    };
                    rt.block_on(async {
                        let first = stream.next().await.expect("expected error item");
                        match first {
                            Err(err) => assert_rng_permanent_dns_error(&err),
                            other => {
                                panic!("expected RNG error from endpoint stream, got {other:?}")
                            }
                        }
                        assert!(stream.next().await.is_none());
                    });
                    assert_eq!(FakeRuntime::now(), start);
                    assert_eq!(rt.pending_timers(), 0);
                },
            );
        });
    }

    #[test]
    fn fake_runtime_deferred_prefill_error_preserves_zero_entropy_paths_and_aborts_post_wake_followups()
     {
        #[derive(Clone, Copy)]
        enum MockReplyKind {
            Answer,
            Truncated,
        }

        struct MockTransportState {
            reply_kind: MockReplyKind,
            udp_sends: AtomicUsize,
            tcp_exchanges: AtomicUsize,
            #[cfg(feature = "doh")]
            tcp_connects: AtomicUsize,
        }

        std::thread_local! {
            static MOCK_TRANSPORT: std::cell::RefCell<Option<Arc<MockTransportState>>> =
                const { std::cell::RefCell::new(None) };
        }

        struct MockUdpSocket {
            pending_reply: Mutex<Option<Vec<u8>>>,
        }

        struct MockReplyTransport;

        fn build_mock_udp_reply(req: &[u8], kind: MockReplyKind) -> Vec<u8> {
            let mut pos = 12;
            while pos < req.len() && req[pos] != 0 {
                pos += 1 + usize::from(req[pos]);
            }
            let qend = pos + 1 + 4;
            let qtype = u16::from_be_bytes([req[pos + 1], req[pos + 2]]);
            let mut reply = Vec::with_capacity(qend + 32);
            reply.extend_from_slice(&req[..2]); // TXID
            match kind {
                MockReplyKind::Truncated => {
                    reply.extend_from_slice(&0x8380u16.to_be_bytes()); // QR=1, TC=1, RD=1, RA=1
                    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                    reply.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
                    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                    reply.extend_from_slice(&req[12..qend]);
                }
                MockReplyKind::Answer => {
                    reply.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1
                    reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                    reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                    reply.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
                    reply.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                    reply.extend_from_slice(&req[12..qend]);
                    reply.extend_from_slice(&[0xC0, 0x0C]); // Name pointer -> QNAME
                    reply.extend_from_slice(&qtype.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes()); // IN
                    reply.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
                    if qtype == 28 {
                        let ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 7);
                        reply.extend_from_slice(&16u16.to_be_bytes());
                        reply.extend_from_slice(&ip.octets());
                    } else {
                        let ip = Ipv4Addr::new(192, 0, 2, 77);
                        reply.extend_from_slice(&4u16.to_be_bytes());
                        reply.extend_from_slice(&ip.octets());
                    }
                }
            }
            reply
        }

        impl DnsTransport for MockReplyTransport {
            type UdpSocket = MockUdpSocket;
            type Sleep = FakeSleep;
            type TcpStream = AsyncIoTcpStream;

            fn now() -> Instant {
                FakeRuntime::now()
            }

            fn system_time() -> SystemTime {
                FakeRuntime::system_time()
            }

            fn sleep_until(deadline: Instant) -> Self::Sleep {
                FakeRuntime::sleep_until(deadline)
            }

            async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
                Ok(MockUdpSocket {
                    pending_reply: Mutex::new(None),
                })
            }

            async fn udp_send(
                sock: &Self::UdpSocket,
                packet: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let kind = MOCK_TRANSPORT.with(|cell| {
                    let st = cell.borrow().as_ref().cloned().unwrap();
                    st.udp_sends.fetch_add(1, Ordering::SeqCst);
                    st.reply_kind
                });
                let reply = build_mock_udp_reply(&packet, kind);
                *sock.pending_reply.lock() = Some(reply);
                let len = packet.len();
                (Ok(len), packet)
            }

            async fn udp_recv(
                sock: &Self::UdpSocket,
                mut buf: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let reply = sock.pending_reply.lock().take().unwrap();
                buf.clear();
                buf.extend_from_slice(&reply);
                (Ok(reply.len()), buf)
            }

            async fn tcp_exchange(
                _server: SocketAddr,
                _query: FramedDnsQuery,
            ) -> Result<Vec<u8>, DnsError> {
                MOCK_TRANSPORT.with(|cell| {
                    let st = cell.borrow().as_ref().cloned().unwrap();
                    st.tcp_exchanges.fetch_add(1, Ordering::SeqCst);
                });
                Err(DnsError::Connect {
                    kind: io::ErrorKind::ConnectionRefused,
                    os_code: None,
                    message: "mock tcp connect refused".to_owned(),
                })
            }

            async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
                #[cfg(feature = "doh")]
                MOCK_TRANSPORT.with(|cell| {
                    if let Some(st) = cell.borrow().as_ref() {
                        st.tcp_connects.fetch_add(1, Ordering::SeqCst);
                    }
                });
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "mock tls tcp connect refused",
                ))
            }
        }

        let with_mock = |reply_kind: MockReplyKind, f: &dyn Fn(&Arc<MockTransportState>)| {
            let st = Arc::new(MockTransportState {
                reply_kind,
                udp_sends: AtomicUsize::new(0),
                tcp_exchanges: AtomicUsize::new(0),
                #[cfg(feature = "doh")]
                tcp_connects: AtomicUsize::new(0),
            });
            struct Clear;
            impl Drop for Clear {
                fn drop(&mut self) {
                    MOCK_TRANSPORT.with(|cell| *cell.borrow_mut() = None);
                }
            }
            MOCK_TRANSPORT.with(|cell| *cell.borrow_mut() = Some(Arc::clone(&st)));
            let _clear = Clear;
            f(&st);
        };

        FakeRuntime::enter(|rt| {
            let start = FakeRuntime::now();
            let server = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
            let hosts = HostsTable::parse("192.0.2.42 hosts-hit.test\n");
            let config = DnsConfig::from_name_servers([server.clone()])
                .with_lookup_order([LookupSource::Files, LookupSource::Dns])
                .with_timeout(Duration::from_secs(2))
                .with_attempts(1)
                .with_cache_max_entries(16);
            let snapshot = SystemConfigSnapshot { config, hosts };
            let state = DnsResolverState::from_snapshot_for_harness(snapshot, 16);
            let cached_name = Name::from_ascii("cached-hit.test.").unwrap();
            let timeline = state.anchor_transport_timeline(start);
            state.cache.insert_positive(
                CacheKey::new(cached_name.clone(), RecordType::A, CacheScope::Global),
                PositiveEntryInput {
                    records: vec![Record::new(
                        cached_name,
                        DnsClass::In,
                        60,
                        Rdata::A(Ipv4Addr::new(192, 0, 2, 99)),
                    )],
                    chain_min_ttl: None,
                    meta: CacheEntryMeta {
                        responder: server.addr,
                        trust_negative_responses: true,
                        authenticated_data: false,
                    },
                },
                timeline.at(start),
            );

            // (a) Entropy-free lookups succeed even when `prefill()` fails.
            with_mock(MockReplyKind::Answer, &|st| {
                // 1. IP literal.
                let ip_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&state),
                    DriverMode::Resolve(ResolveRequest::new("192.0.2.1", 443)),
                    None,
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                ));
                assert_eq!(
                    match ip_res {
                        DriverResult::Addresses(Ok(addrs)) => addrs,
                        other => panic!("expected IP literal success, got {other:?}"),
                    },
                    vec!["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
                );

                // 2. `/etc/hosts` hit.
                let hosts_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&state),
                    DriverMode::Resolve(
                        ResolveRequest::new("hosts-hit.test", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    ),
                    None,
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                ));
                assert_eq!(
                    match hosts_res {
                        DriverResult::Addresses(Ok(addrs)) => addrs,
                        other => panic!("expected hosts hit success, got {other:?}"),
                    },
                    vec!["192.0.2.42:443".parse::<SocketAddr>().unwrap()]
                );

                // 3. DNS cache hit.
                let cache_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&state),
                    DriverMode::Resolve(
                        ResolveRequest::new("cached-hit.test.", 443)
                            .with_address_family(AddressFamily::Ipv4Only),
                    ),
                    None,
                    GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                ));
                assert_eq!(
                    match cache_res {
                        DriverResult::Addresses(Ok(addrs)) => addrs,
                        other => panic!("expected cache hit success, got {other:?}"),
                    },
                    vec!["192.0.2.99:443".parse::<SocketAddr>().unwrap()]
                );
                assert_eq!(st.udp_sends.load(Ordering::SeqCst), 0);

                // 4. DoH (`id = 0`) builds & dispatches query without RNG even when prefill fails.
                #[cfg(feature = "doh")]
                {
                    let doh_server = NameServer::doh(
                        "192.0.2.53:443".parse().unwrap(),
                        "https://dns.example.test/dns-query",
                    )
                    .unwrap();
                    let doh_config = DnsConfig::from_name_servers([doh_server])
                        .with_lookup_order([LookupSource::Dns])
                        .with_timeout(Duration::from_secs(2))
                        .with_attempts(1)
                        .with_cache_max_entries(0);
                    let doh_state = DnsResolverState::from_snapshot_for_harness(
                        SystemConfigSnapshot {
                            config: doh_config,
                            hosts: Default::default(),
                        },
                        0,
                    );
                    let doh_res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                        doh_state,
                        DriverMode::Resolve(
                            ResolveRequest::new("doh-zero-id.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        ),
                        None,
                        GetrandomDnsRng::with_error(getrandom::Error::UNSUPPORTED),
                    ));
                    assert_eq!(st.tcp_connects.load(Ordering::SeqCst), 1);
                    match doh_res {
                        DriverResult::Addresses(Err(err)) => {
                            assert!(
                                !err.to_string().contains("DNS cryptographic RNG failed"),
                                "DoH (id = 0) must not fail on RNG error: {err:?}"
                            );
                        }
                        other => panic!("expected mock DoH connect error, got {other:?}"),
                    }
                }
            });

            // 200 ASCII letters (4 labels x 50 letters + `.test.`), so dual-stack
            // `AAAA` + `A` draws `2 * (2 + 32) = 68` bytes in `start`, leaving
            // `128 - 68 = 60 < MIN_PREFILL_BYTES (72)` and forcing a refill on the
            // very next `DriverWake::Exchange(_)`.
            let long_host = format!(
                "{}.{}.{}.{}.test.",
                "a".repeat(50),
                "b".repeat(50),
                "c".repeat(50),
                "d".repeat(50)
            );
            let uncached_state = test_state("192.0.2.53:53".parse().unwrap());

            // (b) Final valid UDP responses arriving on `DriverWake::Exchange(_)`
            //     succeed even when post-wake `prefill()` fails right before wake.
            with_mock(MockReplyKind::Answer, &|st| {
                let res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&uncached_state),
                    DriverMode::Resolve(
                        ResolveRequest::new(&long_host, 443)
                            .with_address_family(AddressFamily::Any),
                    ),
                    None,
                    GetrandomDnsRng::failing_after_refills(1, getrandom::Error::UNSUPPORTED),
                ));
                let addrs = match res {
                    DriverResult::Addresses(Ok(addrs)) => addrs,
                    other => panic!("expected final answers to survive prefill error: {other:?}"),
                };
                assert_eq!(addrs.len(), 2);
                assert!(addrs.contains(&"[2001:db8::7]:443".parse::<SocketAddr>().unwrap()));
                assert!(addrs.contains(&"192.0.2.77:443".parse::<SocketAddr>().unwrap()));
                assert_eq!(st.udp_sends.load(Ordering::SeqCst), 2);
                assert_eq!(st.tcp_exchanges.load(Ordering::SeqCst), 0);
            });

            // (c) Post-wake follow-up needing RNG (TC=1 -> TCP fallback) fails
            //     closed immediately after post-wake `prefill()` records
            //     `pending_error`, with zero TCP attempts and Permanent kind.
            with_mock(MockReplyKind::Truncated, &|st| {
                let res = rt.block_on(drive_lookup_machine_with_rng::<MockReplyTransport>(
                    Arc::clone(&uncached_state),
                    DriverMode::Resolve(
                        ResolveRequest::new(&long_host, 443)
                            .with_address_family(AddressFamily::Any),
                    ),
                    None,
                    GetrandomDnsRng::failing_after_refills(1, getrandom::Error::UNSUPPORTED),
                ));
                match res {
                    DriverResult::Addresses(Err(err)) => assert_rng_permanent_dns_error(&err),
                    other => panic!("expected post-wake TC=1 RNG failure, got {other:?}"),
                }
                assert_eq!(
                    st.udp_sends.load(Ordering::SeqCst),
                    1,
                    "abort_fatal must cancel the unpolled sibling exchange before it hits the wire"
                );
                assert_eq!(
                    st.tcp_exchanges.load(Ordering::SeqCst),
                    0,
                    "failed post-wake prefill must abort before sending any TCP fallback query"
                );
            });
            assert_eq!(FakeRuntime::now(), start);
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn fake_runtime_dnssec_wall_clock_and_zero_wall_reads_when_disabled() {
        let root_key = DnskeyRecord {
            flags: DNSKEY_FLAG_ZONE | DNSKEY_FLAG_SEP,
            protocol: DNSKEY_PROTOCOL_DNSSEC,
            algorithm: 15,
            public_key: vec![0x77; 32],
        };
        let root_digest = crate::sha256::compute(&root_key.ds_digest_input(&Name::root())).to_vec();
        let anchor =
            DnssecTrustAnchor::from_ds(".", root_key.key_tag(), root_key.algorithm, 2, root_digest)
                .unwrap();

        const BASE_SECS: u32 = 1_700_000_000;
        const EXPIRY_SECS: u32 = BASE_SECS + 100;

        thread_local! {
            static DNSSEC_KEY: RefCell<Option<DnskeyRecord>> = const { RefCell::new(None) };
        }

        struct DnssecMockSocket {
            reply: Mutex<Option<Vec<u8>>>,
        }

        struct DnssecMockTransport;

        impl DnsTransport for DnssecMockTransport {
            type UdpSocket = DnssecMockSocket;
            type Sleep = FakeSleep;
            type TcpStream = AsyncIoTcpStream;

            fn now() -> Instant {
                FakeRuntime::now()
            }

            fn system_time() -> SystemTime {
                FakeRuntime::system_time()
            }

            fn sleep_until(deadline: Instant) -> Self::Sleep {
                FakeRuntime::sleep_until(deadline)
            }

            async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
                Ok(DnssecMockSocket {
                    reply: Mutex::new(None),
                })
            }

            async fn udp_send(
                sock: &Self::UdpSocket,
                packet: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let query = decode_message(&packet, WireMode::Unicast).unwrap();
                let q = &query.questions[0];
                let key = DNSSEC_KEY.with(|cell| cell.borrow().clone().unwrap());
                let sign = |rrset: &[Record]| -> Record {
                    let owner = &rrset[0].name;
                    let ttl = rrset[0].raw_ttl;
                    let mut rrsig = RrsigRecord {
                        type_covered: rrset[0].rtype(),
                        algorithm: key.algorithm,
                        labels: owner.label_count() as u8,
                        orig_ttl: ttl,
                        expiration: EXPIRY_SECS,
                        inception: BASE_SECS - 100,
                        key_tag: key.key_tag(),
                        signer_name: Name::root(),
                        signature: Vec::new(),
                    };
                    let refs: Vec<&Record> = rrset.iter().collect();
                    let signed =
                        encode_rrsig_signed_data(owner, DnsClass::In, &rrsig, &refs).unwrap();
                    rrsig.signature =
                        MockDnssecCrypto::sign(key.algorithm, &key.public_key, &signed);
                    Record::new(owner.clone(), DnsClass::In, ttl, Rdata::Rrsig(rrsig))
                };
                let answers = if q.qtype == RecordType::Dnskey && q.qname.is_root() {
                    let rr =
                        Record::new(Name::root(), DnsClass::In, 300, Rdata::Dnskey(key.clone()));
                    let sig = sign(std::slice::from_ref(&rr));
                    vec![rr, sig]
                } else {
                    let rr = Record::new(
                        q.qname.clone(),
                        DnsClass::In,
                        300,
                        Rdata::A(Ipv4Addr::new(192, 0, 2, 123)),
                    );
                    let sig = sign(std::slice::from_ref(&rr));
                    vec![rr, sig]
                };
                let mut hdr = Header::new_query(query.header.id);
                hdr.qr = true;
                hdr.rd = true;
                hdr.ra = true;
                hdr.opcode = Opcode::Query;
                hdr.rcode = Rcode::NoError;
                let wire = encode_message(
                    &Message {
                        header: hdr,
                        questions: query.questions,
                        answers,
                        authorities: Vec::new(),
                        additionals: Vec::new(),
                        edns: None,
                    },
                    WireMode::Unicast,
                )
                .unwrap();
                *sock.reply.lock() = Some(wire);
                let len = packet.len();
                (Ok(len), packet)
            }

            async fn udp_recv(
                sock: &Self::UdpSocket,
                mut buf: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let reply = sock.reply.lock().take().unwrap();
                buf.clear();
                buf.extend_from_slice(&reply);
                (Ok(reply.len()), buf)
            }

            async fn tcp_exchange(
                _server: SocketAddr,
                _query: FramedDnsQuery,
            ) -> Result<Vec<u8>, DnsError> {
                Err(DnsError::UnsupportedTransport)
            }

            async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
            }
        }

        struct ClearKey;
        impl Drop for ClearKey {
            fn drop(&mut self) {
                DNSSEC_KEY.with(|cell| *cell.borrow_mut() = None);
            }
        }
        DNSSEC_KEY.with(|cell| *cell.borrow_mut() = Some(root_key));
        let _clear = ClearKey;

        FakeRuntime::enter(|rt| {
            rt.set_system_time(UNIX_EPOCH + Duration::from_secs(u64::from(BASE_SECS)));
            let server = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();

            // 1. With `DnssecPolicy::Disabled`, zero wall-clock reads occur!
            let disabled_cfg = DnsConfig::from_name_servers([server.clone()])
                .with_lookup_order([LookupSource::Dns]);
            let disabled_state = DnsResolverState::from_snapshot_with_machine_config(
                SystemConfigSnapshot {
                    config: disabled_cfg,
                    hosts: HostsTable::default(),
                },
                0,
                LookupMachineConfig::default()
                    .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict())),
            );
            let res_disabled = rt.block_on(drive_lookup_machine::<DnssecMockTransport>(
                Arc::clone(&disabled_state),
                DriverMode::Resolve(
                    ResolveRequest::new("app.", 443).with_address_family(AddressFamily::Ipv4Only),
                ),
                None,
            ));
            assert!(matches!(
                res_disabled,
                DriverResult::Addresses(Ok(ref addrs))
                    if addrs == &["192.0.2.123:443".parse().unwrap()]
            ));
            assert_eq!(
                rt.wall_reads(),
                0,
                "DnssecPolicy::Disabled must not sample RuntimeCompletion::system_time()"
            );

            // 2. With `DnssecPolicy::Validate`, wall clock is sampled from
            //    FakeRuntime: succeeds inside [inception, expiration], and
            //    fails closed with `SignatureTimeInvalid` once virtual wall
            //    time advances past `EXPIRY_SECS`!
            let val_cfg = DnsConfig::from_name_servers([server])
                .with_lookup_order([LookupSource::Dns])
                .with_dnssec(DnssecPolicy::Validate)
                .with_dnssec_trust_anchors([anchor]);
            let val_state = DnsResolverState::from_snapshot_with_machine_config(
                SystemConfigSnapshot {
                    config: val_cfg,
                    hosts: HostsTable::default(),
                },
                0,
                LookupMachineConfig::default()
                    .with_dnssec_crypto(Arc::new(MockDnssecCrypto::strict())),
            );
            let res_valid = rt.block_on(drive_lookup_machine::<DnssecMockTransport>(
                Arc::clone(&val_state),
                DriverMode::Resolve(
                    ResolveRequest::new("app.", 443).with_address_family(AddressFamily::Ipv4Only),
                ),
                None,
            ));
            assert!(matches!(
                res_valid,
                DriverResult::Addresses(Ok(ref addrs))
                    if addrs == &["192.0.2.123:443".parse().unwrap()]
            ));
            assert!(
                rt.wall_reads() > 0,
                "DnssecPolicy::Validate must sample FakeRuntime::system_time()"
            );

            // Advance FakeRuntime wall clock past RRSIG expiration!
            rt.set_system_time(UNIX_EPOCH + Duration::from_secs(u64::from(EXPIRY_SECS) + 10));
            let res_expired = rt.block_on(drive_lookup_machine::<DnssecMockTransport>(
                Arc::clone(&val_state),
                DriverMode::Resolve(
                    ResolveRequest::new("app.", 443).with_address_family(AddressFamily::Ipv4Only),
                ),
                None,
            ));
            match res_expired {
                DriverResult::Addresses(Err(err)) => {
                    assert_eq!(
                        err.dns().and_then(DnsError::dnssec_validation_kind),
                        Some(DnssecValidationKind::SignatureTimeInvalid)
                    );
                }
                other => panic!(
                    "expected DNSSEC SignatureTimeInvalid after wall clock advance, got {other:?}"
                ),
            }
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn fake_runtime_route_probing_enforces_rfc6724_freshness_deadline_and_disabled_skip() {
        //= references/rfc/rfc6724.txt#section-8
        //= type=test
        //# In any case, if the implementation uses cached and possibly stale
        //# information in its implementation of destination address selection or
        //# if the ordering of a cached list of destination addresses is possibly
        //# stale, then it MUST ensure that the destination address ordering
        //# returned to the application is no more than one second out of date.
        struct ProbeTestState {
            v6_reachable: AtomicBool,
            hang_probe: AtomicBool,
            udp_sends: AtomicUsize,
            route_probes: AtomicUsize,
        }

        std::thread_local! {
            static PROBE_STATE: std::cell::RefCell<Option<Arc<ProbeTestState>>> =
                const { std::cell::RefCell::new(None) };
        }

        struct RouteProbeMockTransport;

        struct RouteProbeMockUdp {
            pending_reply: std::cell::RefCell<Option<Vec<u8>>>,
        }

        impl DnsTransport for RouteProbeMockTransport {
            type UdpSocket = RouteProbeMockUdp;
            type Sleep = FakeSleep;
            type TcpStream = AsyncIoTcpStream;

            fn now() -> Instant {
                FakeRuntime::now()
            }

            fn system_time() -> SystemTime {
                FakeRuntime::system_time()
            }

            fn sleep_until(deadline: Instant) -> Self::Sleep {
                FakeRuntime::sleep_until(deadline)
            }

            async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
                Ok(RouteProbeMockUdp {
                    pending_reply: std::cell::RefCell::new(None),
                })
            }

            async fn udp_send(
                sock: &Self::UdpSocket,
                packet: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                PROBE_STATE.with(|cell| {
                    if let Some(st) = cell.borrow().as_ref() {
                        st.udp_sends.fetch_add(1, Ordering::SeqCst);
                    }
                });
                let req = decode_message(&packet, WireMode::Unicast).expect("valid query");
                let q = req.questions[0].clone();
                let answers = match q.qtype {
                    RecordType::A => vec![Record::new(
                        q.qname.clone(),
                        DnsClass::In,
                        60,
                        Rdata::A(std::net::Ipv4Addr::new(198, 51, 100, 10)),
                    )],
                    RecordType::Aaaa => vec![Record::new(
                        q.qname.clone(),
                        DnsClass::In,
                        60,
                        Rdata::Aaaa("2001:db8::10".parse().unwrap()),
                    )],
                    _ => Vec::new(),
                };
                let mut hdr = Header::new_query(req.header.id);
                hdr.qr = true;
                hdr.opcode = Opcode::Query;
                hdr.rd = req.header.rd;
                hdr.ra = true;
                hdr.rcode = Rcode::NoError;
                let reply = encode_message(
                    &Message {
                        header: hdr,
                        questions: vec![q],
                        answers,
                        authorities: Vec::new(),
                        additionals: Vec::new(),
                        edns: None,
                    },
                    WireMode::Unicast,
                )
                .expect("encode reply");
                *sock.pending_reply.borrow_mut() = Some(reply);
                (Ok(packet.len()), packet)
            }

            async fn udp_recv(
                sock: &Self::UdpSocket,
                mut buf: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let bytes = sock
                    .pending_reply
                    .borrow_mut()
                    .take()
                    .expect("reply queued");
                buf.clear();
                buf.extend_from_slice(&bytes);
                (Ok(bytes.len()), buf)
            }

            async fn probe_route(destination: SocketAddr) -> Option<SourceAddressInfo> {
                let (v6_ok, hang) = PROBE_STATE.with(|cell| {
                    let guard = cell.borrow();
                    let st = guard.as_ref().expect("probe state installed");
                    st.route_probes.fetch_add(1, Ordering::SeqCst);
                    (
                        st.v6_reachable.load(Ordering::SeqCst),
                        st.hang_probe.load(Ordering::SeqCst),
                    )
                });
                if hang {
                    return std::future::pending().await;
                }
                match destination.ip() {
                    IpAddr::V6(_) if v6_ok => {
                        Some(SourceAddressInfo::from_ip("2001:db8::2".parse().unwrap()))
                    }
                    IpAddr::V6(_) => None,
                    IpAddr::V4(_) => {
                        Some(SourceAddressInfo::from_ip("198.51.100.2".parse().unwrap()))
                    }
                }
            }

            async fn tcp_exchange(
                _server: SocketAddr,
                _query: FramedDnsQuery,
            ) -> Result<Vec<u8>, DnsError> {
                Err(DnsError::UnsupportedTransport)
            }

            async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "mock tcp"))
            }
        }

        FakeRuntime::enter(|rt| {
            let probe_state = Arc::new(ProbeTestState {
                v6_reachable: AtomicBool::new(false),
                hang_probe: AtomicBool::new(false),
                udp_sends: AtomicUsize::new(0),
                route_probes: AtomicUsize::new(0),
            });
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    PROBE_STATE.with(|cell| *cell.borrow_mut() = None);
                }
            }
            PROBE_STATE.with(|cell| *cell.borrow_mut() = Some(Arc::clone(&probe_state)));
            let _reset = Reset;

            let server = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
            let config = DnsConfig::from_name_servers([server.clone()])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(2))
                .with_attempts(1)
                .with_cache_max_entries(64);
            let state = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config,
                    hosts: Default::default(),
                },
                64,
            );

            // 1. Cold dual-stack lookup while IPv6 is unreachable: IPv4 sorts first (Rule 1).
            let first = rt.block_on(drive_lookup_machine::<RouteProbeMockTransport>(
                Arc::clone(&state),
                DriverMode::Resolve(ResolveRequest::new("fresh.example.", 443)),
                None,
            ));
            assert!(matches!(
                first,
                DriverResult::Addresses(Ok(ref addrs))
                    if addrs == &[
                        "198.51.100.10:443".parse().unwrap(),
                        "[2001:db8::10]:443".parse().unwrap(),
                    ]
            ));
            assert_eq!(probe_state.udp_sends.load(Ordering::SeqCst), 2);
            assert_eq!(probe_state.route_probes.load(Ordering::SeqCst), 2);

            // 2. Network regains IPv6 route while DNS answers are still cached:
            //    zero wire packets sent, fresh route probe runs (0ms staleness), IPv6 now wins!
            probe_state.v6_reachable.store(true, Ordering::SeqCst);
            let second = rt.block_on(drive_lookup_machine::<RouteProbeMockTransport>(
                Arc::clone(&state),
                DriverMode::Resolve(ResolveRequest::new("fresh.example.", 443)),
                None,
            ));
            assert!(matches!(
                second,
                DriverResult::Addresses(Ok(ref addrs))
                    if addrs == &[
                        "[2001:db8::10]:443".parse().unwrap(),
                        "198.51.100.10:443".parse().unwrap(),
                    ]
            ));
            assert_eq!(
                probe_state.udp_sends.load(Ordering::SeqCst),
                2,
                "cached lookup must send zero DNS wire packets"
            );
            assert_eq!(
                probe_state.route_probes.load(Ordering::SeqCst),
                4,
                "cached lookup must re-probe fresh kernel routes per RFC 6724 §8"
            );

            // 3. Stalled route probe is bounded by overall timeout and cancels cleanly.
            probe_state.hang_probe.store(true, Ordering::SeqCst);
            let mut timed_fut = std::pin::pin!(drive_lookup_machine::<RouteProbeMockTransport>(
                Arc::clone(&state),
                DriverMode::Resolve(
                    ResolveRequest::new("fresh.example.", 443)
                        .with_timeout(Some(Duration::from_millis(50))),
                ),
                None,
            ));
            assert!(rt.poll_until_stalled(timed_fut.as_mut()).is_pending());
            rt.advance_and_drive(Duration::from_millis(50));
            assert!(matches!(
                rt.poll_until_stalled(timed_fut.as_mut()),
                Poll::Ready(DriverResult::Addresses(Err(AioductError::Timeout)))
            ));
            assert_eq!(rt.pending_timers(), 0);

            // 4. Disabling address_selection skips route probing completely.
            probe_state.hang_probe.store(false, Ordering::SeqCst);
            let before_probes = probe_state.route_probes.load(Ordering::SeqCst);
            let disabled_cfg = DnsConfig::from_name_servers([server])
                .with_lookup_order([LookupSource::Dns])
                .with_address_selection(false);
            let disabled_state = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: disabled_cfg,
                    hosts: Default::default(),
                },
                0,
            );
            let disabled_res = rt.block_on(drive_lookup_machine::<RouteProbeMockTransport>(
                disabled_state,
                DriverMode::Resolve(ResolveRequest::new("fresh.example.", 443)),
                None,
            ));
            assert!(matches!(disabled_res, DriverResult::Addresses(Ok(ref a)) if a.len() == 2));
            assert_eq!(
                probe_state.route_probes.load(Ordering::SeqCst),
                before_probes
            );

            // 5. Batches larger than `MAX_CONSECUTIVE_ROUTE_PROBES` (16) yield
            //    cooperatively across batches and respect mid-batch deadlines.
            let mut big_hosts_text = String::new();
            for i in 1..=20u8 {
                big_hosts_text.push_str(&format!("198.51.100.{i} many.example\n"));
            }
            let big_cfg =
                DnsConfig::from_name_servers([
                    NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap()
                ])
                .with_lookup_order([LookupSource::Files])
                .with_address_selection(true);
            let big_state = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: big_cfg,
                    hosts: HostsTable::parse(&big_hosts_text),
                },
                0,
            );
            let probes_before_big = probe_state.route_probes.load(Ordering::SeqCst);
            let mut big_fut = std::pin::pin!(drive_lookup_machine::<RouteProbeMockTransport>(
                Arc::clone(&big_state),
                DriverMode::Resolve(ResolveRequest::new("many.example", 443)),
                None,
            ));
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            // First poll probes 16 destinations then yields via YieldToExecutor -> Pending!
            assert!(
                big_fut.as_mut().poll(&mut cx).is_pending(),
                "probing > MAX_CONSECUTIVE_ROUTE_PROBES (16) must yield cooperatively"
            );
            assert_eq!(
                probe_state.route_probes.load(Ordering::SeqCst) - probes_before_big,
                MAX_CONSECUTIVE_ROUTE_PROBES
            );
            // Subsequent poll completes the remaining 4 destinations cleanly.
            assert!(matches!(
                rt.poll_until_stalled(big_fut.as_mut()),
                Poll::Ready(DriverResult::Addresses(Ok(ref a))) if a.len() == 20
            ));
            assert_eq!(
                probe_state.route_probes.load(Ordering::SeqCst) - probes_before_big,
                20
            );

            // Mid-batch timeout expiry after the cooperative yield cancels remaining probes.
            let mut mid_fut = std::pin::pin!(drive_lookup_machine::<RouteProbeMockTransport>(
                Arc::clone(&big_state),
                DriverMode::Resolve(
                    ResolveRequest::new("many.example", 443)
                        .with_timeout(Some(Duration::from_millis(10))),
                ),
                None,
            ));
            assert!(mid_fut.as_mut().poll(&mut cx).is_pending());
            rt.advance_and_drive(Duration::from_millis(10));
            assert!(matches!(
                rt.poll_until_stalled(mid_fut.as_mut()),
                Poll::Ready(DriverResult::Addresses(Err(AioductError::Timeout)))
            ));
            assert_eq!(rt.pending_timers(), 0);

            // Direct `run_route_probe` check when deadline is already reached returns TimedOut.
            let probe_timeline = Timeline::new(FakeRuntime::now());
            assert!(matches!(
                rt.block_on(run_route_probe::<RouteProbeMockTransport>(
                    RouteProbeId::from_raw(1),
                    vec!["198.51.100.1:443".parse().unwrap()],
                    Some(MonoDeadline::new(probe_timeline, MonoTime::ZERO)),
                )),
                RouteProbeOutcome::TimedOut
            ));
        });
    }

    #[cfg(feature = "tokio")]
    #[tokio::test(start_paused = true)]
    async fn tokio_paused_time_advances_dns_driver_without_busy_spin() {
        use crate::dns::driver::transport::TokioTransport;

        // 1. SleepUntilMono<TokioTransport> advances cleanly with zero busy-spin.
        let timeline = Timeline::new(TokioTransport::now());
        let mono_polls = Arc::new(AtomicUsize::new(0));
        let mono_polls_check = Arc::clone(&mono_polls);
        let mono_end_instant = TokioTransport::now() + Duration::from_secs(20);
        let mono_deadline = MonoDeadline::new(timeline, timeline.at(mono_end_instant));
        let mut mono_timer = pin!(mono_deadline.sleep::<TokioTransport>());
        poll_fn(|cx| {
            mono_polls_check.fetch_add(1, Ordering::SeqCst);
            mono_timer.as_mut().poll(cx)
        })
        .await;
        assert_eq!(TokioTransport::now(), mono_end_instant);
        assert!(
            mono_polls.load(Ordering::SeqCst) <= 2,
            "SleepUntilMono<TokioTransport> must not busy-spin under paused Tokio time (polled {} times)",
            mono_polls.load(Ordering::SeqCst)
        );

        // 2. MonoDeadline::race fires at virtual deadline.
        let mono_race_end = TokioTransport::now() + Duration::from_secs(10);
        let mono_timed_out: Option<()> = MonoDeadline::new(timeline, timeline.at(mono_race_end))
            .race::<TokioTransport, _>(pending())
            .await;
        assert!(mono_timed_out.is_none());
        assert_eq!(TokioTransport::now(), mono_race_end);

        // 3. Full DNS driver loop (resolve + endpoints + service binding) times
        //    out cleanly on a silent socket under paused Tokio time without
        //    spinning on wall clock.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let config =
            DnsConfig::from_name_servers([NameServer::udp(silent.local_addr().unwrap()).unwrap()])
                .with_lookup_order([LookupSource::Dns])
                .with_timeout(Duration::from_secs(30))
                .with_attempts(1)
                .with_cache_max_entries(0);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        let state = DnsResolverState::from_snapshot_for_harness(snapshot, 0);

        let resolve_deadline = TokioTransport::now() + Duration::from_secs(5);
        let resolve_res = drive_lookup_machine::<TokioTransport>(
            Arc::clone(&state),
            DriverMode::Resolve(
                ResolveRequest::new("paused-tokio.test.", 443)
                    .with_address_family(AddressFamily::Ipv4Only)
                    .with_timeout(Some(Duration::from_secs(5))),
            ),
            None,
        )
        .await;
        assert!(matches!(
            resolve_res,
            DriverResult::Addresses(Err(AioductError::Timeout))
        ));
        assert!(TokioTransport::now() >= resolve_deadline);

        let ep_deadline = TokioTransport::now() + Duration::from_secs(5);
        let mut stream = drive_endpoints::<TokioTransport>(
            Arc::clone(&state),
            EndpointQuery {
                host: "paused-tokio-ep.test.".to_owned(),
                port: 443,
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Initial,
                timeout: Some(Duration::from_secs(5)),
            },
        );
        assert!(matches!(
            stream.next().await,
            Some(Err(AioductError::Timeout))
        ));
        assert!(stream.next().await.is_none());
        assert!(TokioTransport::now() >= ep_deadline);

        let sb_deadline = TokioTransport::now() + Duration::from_secs(5);
        let sb_res = run_service_binding::<TokioTransport>(
            state,
            ServiceBindingQuery::https("paused-tokio-sb.test.", 443)
                .with_timeout(Some(Duration::from_secs(5))),
            None,
        )
        .await;
        assert!(matches!(sb_res, Err(AioductError::Timeout)));
        assert!(TokioTransport::now() >= sb_deadline);
    }

    #[test]
    fn sleep_until_mono_segments_far_future_handles_early_wake_and_parks_mono_max() {
        FakeRuntime::enter(|rt| {
            // 1. Early-waking underlying timer re-arms and cooperatively yields
            //    until virtual clock reaches target (zero busy-spin).
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::ImmediateEarlyWake,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let timeline = Timeline::new(FakeRuntime::now());
                    let target = MonoTime::ZERO.plus(Duration::from_millis(10));
                    let dl = MonoDeadline::new(timeline, target);
                    let waker_counter = CountingWaker::new();
                    let waker = Waker::from(Arc::clone(&waker_counter));
                    let mut cx = Context::from_waker(&waker);

                    let mut timer = pin!(dl.sleep::<ScriptedTransport>());
                    assert!(timer.as_mut().poll(&mut cx).is_pending());
                    assert_eq!(waker_counter.count(), 1);
                    rt.advance(Duration::from_millis(10));
                    assert!(timer.as_mut().poll(&mut cx).is_ready());
                },
            );

            // 2. Reachable far-future deadline (> MAX_SLEEP_SEGMENT) fires at
            //    the exact target across bounded segments, while unreachable
            //    `MonoTime::MAX` parks with zero timer and zero waker wakes.
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Ok,
                    send: ScriptedSendMode::RetryEintr,
                },
                || {
                    let start = FakeRuntime::now();
                    let timeline = Timeline::new(start);
                    let waker_counter = CountingWaker::new();
                    let waker = Waker::from(Arc::clone(&waker_counter));
                    let mut cx = Context::from_waker(&waker);

                    let long_dur = MAX_SLEEP_SEGMENT + Duration::from_secs(37);
                    let target = MonoTime::ZERO.plus(long_dur);
                    let mut timer =
                        pin!(MonoDeadline::new(timeline, target).sleep::<ScriptedTransport>());
                    assert!(timer.as_mut().poll(&mut cx).is_pending());
                    assert_eq!(rt.pending_timers(), 1);

                    rt.advance(MAX_SLEEP_SEGMENT);
                    assert!(timer.as_mut().poll(&mut cx).is_pending());
                    assert_eq!(rt.pending_timers(), 1);

                    rt.advance(Duration::from_secs(36));
                    assert!(timer.as_mut().poll(&mut cx).is_pending());

                    rt.advance(Duration::from_secs(1));
                    assert!(timer.as_mut().poll(&mut cx).is_ready());
                    assert_eq!(FakeRuntime::now(), start + long_dur);
                    assert_eq!(rt.pending_timers(), 0);

                    {
                        let mut race = pin!(
                            MonoDeadline::new(timeline, MonoTime::MAX)
                                .race::<ScriptedTransport, _>(pending::<u32>())
                        );
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert_eq!(rt.pending_timers(), 1);
                        rt.advance(MAX_SLEEP_SEGMENT);
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        rt.advance(Duration::MAX);
                        let wakes_before_park = waker_counter.count();
                        assert!(race.as_mut().poll(&mut cx).is_pending());
                        assert_eq!(
                            rt.pending_timers(),
                            0,
                            "unreachable deadline at Instant::MAX must park without arming"
                        );
                        assert_eq!(
                            waker_counter.count(),
                            wakes_before_park,
                            "parking on unreachable deadline must not self-wake or busy-spin"
                        );
                    }
                    assert_eq!(rt.pending_timers(), 0);
                },
            );
        });
    }

    #[test]
    fn lazy_timeline_anchors_inside_fake_runtime_and_materializes_ttl() {
        static UDP_SENDS: AtomicUsize = AtomicUsize::new(0);

        struct TimedMockSocket {
            pending_reply: Mutex<Vec<u8>>,
        }

        struct TimedMockTransport;

        impl DnsTransport for TimedMockTransport {
            type UdpSocket = TimedMockSocket;
            type Sleep = FakeSleep;
            type TcpStream = AsyncIoTcpStream;

            fn now() -> Instant {
                FakeRuntime::now()
            }

            fn system_time() -> SystemTime {
                FakeRuntime::system_time()
            }

            fn sleep_until(deadline: Instant) -> Self::Sleep {
                FakeRuntime::sleep_until(deadline)
            }

            async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
                Ok(TimedMockSocket {
                    pending_reply: Mutex::new(Vec::new()),
                })
            }

            async fn udp_send(
                sock: &Self::UdpSocket,
                packet: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                UDP_SENDS.fetch_add(1, Ordering::SeqCst);
                let req = decode_message(&packet, WireMode::Unicast).unwrap();
                let q = &req.questions[0];
                let answer = match q.qtype {
                    RecordType::A => Record::new(
                        q.qname.clone(),
                        DnsClass::In,
                        45,
                        Rdata::A(Ipv4Addr::new(192, 0, 2, 77)),
                    ),
                    RecordType::Aaaa => Record::new(
                        q.qname.clone(),
                        DnsClass::In,
                        60,
                        Rdata::Aaaa(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77)),
                    ),
                    RecordType::Https => Record::new(
                        q.qname.clone(),
                        DnsClass::In,
                        75,
                        Rdata::Https(SvcbRecord {
                            priority: 1,
                            target_name: Name::root(),
                            params: vec![SvcParam::Alpn(vec![b"h2".to_vec()])],
                        }),
                    ),
                    other => panic!("unexpected qtype {other:?}"),
                };
                let mut hdr = Header::new_query(req.header.id);
                hdr.qr = true;
                hdr.rd = true;
                hdr.ra = true;
                hdr.opcode = Opcode::Query;
                hdr.rcode = Rcode::NoError;
                let reply = encode_message(
                    &Message {
                        header: hdr,
                        questions: req.questions.clone(),
                        answers: vec![answer],
                        authorities: vec![],
                        additionals: vec![],
                        edns: None,
                    },
                    WireMode::Unicast,
                )
                .unwrap();
                *sock.pending_reply.lock() = reply;
                (Ok(packet.len()), packet)
            }

            async fn udp_recv(
                sock: &Self::UdpSocket,
                mut buf: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let data = sock.pending_reply.lock().clone();
                buf.clear();
                buf.extend_from_slice(&data);
                (Ok(buf.len()), buf)
            }

            async fn tcp_exchange(
                _server: SocketAddr,
                _query: FramedDnsQuery,
            ) -> Result<Vec<u8>, DnsError> {
                Err(DnsError::UnsupportedTransport)
            }

            async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
            }
        }

        // Construct resolver state OUTSIDE `FakeRuntime::enter` — timeline must
        // stay unanchored (never sampling wall-clock `Instant::now()`).
        let server = NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap();
        let config = DnsConfig::from_name_servers([server])
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_secs(5))
            .with_attempts(1)
            .with_cache_max_entries(16);
        let state = DnsResolverState::from_snapshot_for_harness(
            SystemConfigSnapshot {
                config,
                hosts: Default::default(),
            },
            16,
        );
        assert!(
            state.anchored_timeline().is_none(),
            "constructing DnsResolverState must not eagerly sample an ambient clock"
        );

        UDP_SENDS.store(0, Ordering::SeqCst);

        FakeRuntime::enter(|rt| {
            // Advance virtual clock far ahead of wall clock so any ambient-clock
            // leak would fail exact remaining-`ttl` assertions immediately.
            rt.advance(Duration::from_secs(120));
            let t_ep = FakeRuntime::now();

            // 0. A zero timeout short-circuits with `Timeout` without anchoring
            //    `state.timeline`.
            let expired = rt.block_on(drive_lookup_machine::<TimedMockTransport>(
                Arc::clone(&state),
                DriverMode::Resolve(
                    ResolveRequest::new("already-expired.test.", 443)
                        .with_address_family(AddressFamily::Ipv4Only)
                        .with_timeout(Some(Duration::ZERO)),
                ),
                None,
            ));
            assert!(matches!(
                expired,
                DriverResult::Addresses(Err(AioductError::Timeout))
            ));
            assert!(
                state.anchored_timeline().is_none(),
                "zero timeout must not anchor DnsResolverState::timeline"
            );
            assert_eq!(UDP_SENDS.load(Ordering::SeqCst), 0);

            // 1. Streaming endpoint lookup anchors `state.timeline` at `t_ep`
            //    and materializes exact remaining `ttl == 45s`.
            let mut stream = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "timeline-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    timeout: Some(Duration::from_secs(10)),
                },
            );
            let first = rt.block_on(stream.next()).unwrap().unwrap();
            assert!(rt.block_on(stream.next()).is_none());
            assert_eq!(state.anchored_timeline().unwrap().origin(), t_ep);
            assert!(matches!(
                first.outcome,
                EndpointOutcome::Addresses(ref addrs)
                    if addrs == &["192.0.2.77:443".parse::<SocketAddr>().unwrap()]
            ));
            assert_eq!(first.ttl, Some(Duration::from_secs(45)));
            assert_eq!(UDP_SENDS.load(Ordering::SeqCst), 1);

            // 2. Advance 10s -> ServiceBinding lookup reuses the same anchored
            //    timeline and materializes exact remaining `ttl == 75s`.
            rt.advance(Duration::from_secs(10));
            let sb_ans = rt
                .block_on(run_service_binding::<TimedMockTransport>(
                    Arc::clone(&state),
                    ServiceBindingQuery::https("timeline-sb.test.", 443)
                        .with_timeout(Some(Duration::from_secs(10))),
                    None,
                ))
                .unwrap();
            assert_eq!(sb_ans.endpoints.len(), 1);
            assert_eq!(sb_ans.ttl, Some(Duration::from_secs(75)));
            assert_eq!(UDP_SENDS.load(Ordering::SeqCst), 2);

            // 3. Cached repeat of both lookups after another 10s sends zero
            //    additional packets and ages remaining `ttl` accurately:
            //    endpoint: 45s - 20s = 25s; service binding: 75s - 10s = 65s.
            rt.advance(Duration::from_secs(10));
            let mut cached_stream = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "timeline-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    timeout: None,
                },
            );
            let cached_ep = rt.block_on(cached_stream.next()).unwrap().unwrap();
            assert!(rt.block_on(cached_stream.next()).is_none());
            assert_eq!(cached_ep.ttl, Some(Duration::from_secs(25)));

            let cached_sb = rt
                .block_on(run_service_binding::<TimedMockTransport>(
                    Arc::clone(&state),
                    ServiceBindingQuery::https("timeline-sb.test.", 443),
                    None,
                ))
                .unwrap();
            assert_eq!(cached_sb.ttl, Some(Duration::from_secs(65)));
            assert_eq!(UDP_SENDS.load(Ordering::SeqCst), 2);
            assert_eq!(rt.pending_timers(), 0);

            // 3b. Dual-family streaming lookup emits queued items lazily
            //     through `InlineSink`: advancing the clock between consumer
            //     pulls ages the second answer's `ttl` at emit time and
            //     saturates at `Duration::ZERO` once past expiry.
            // First populate the cache with both A (45s) and AAAA (60s) at `t_dual`.
            let mut warm_dual = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "dual-family-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Any,
                    selection: EndpointSelection::Initial,
                    timeout: None,
                },
            );
            let warm_1 = rt.block_on(warm_dual.next()).unwrap().unwrap();
            let warm_2 = rt.block_on(warm_dual.next()).unwrap().unwrap();
            assert!(rt.block_on(warm_dual.next()).is_none());
            assert_ne!(warm_1.families, warm_2.families);
            assert!(matches!(warm_1.outcome, EndpointOutcome::Addresses(_)));
            assert!(matches!(warm_2.outcome, EndpointOutcome::Addresses(_)));

            // Cached dual-family stream queues both `EmitAnswer` actions in one
            // `LookupMachine::start` step; pausing 10s between pulls must age
            // the second emitted answer at emission time.
            let mut dual_stream = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "dual-family-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Any,
                    selection: EndpointSelection::Initial,
                    timeout: None,
                },
            );
            let first_family = rt.block_on(dual_stream.next()).unwrap().unwrap();
            assert!(matches!(
                first_family.outcome,
                EndpointOutcome::Addresses(_)
            ));
            let first_expected = if first_family.families == crate::EndpointFamilies::Ipv4 {
                Duration::from_secs(45)
            } else {
                Duration::from_secs(60)
            };
            assert_eq!(first_family.ttl, Some(first_expected));

            rt.advance(Duration::from_secs(10));
            let second_family = rt.block_on(dual_stream.next()).unwrap().unwrap();
            assert_ne!(second_family.families, first_family.families);
            assert!(matches!(
                second_family.outcome,
                EndpointOutcome::Addresses(_)
            ));
            let second_base = if second_family.families == crate::EndpointFamilies::Ipv4 {
                Duration::from_secs(45)
            } else {
                Duration::from_secs(60)
            };
            assert_eq!(
                second_family.ttl,
                Some(second_base - Duration::from_secs(10)),
                "second streamed family answer must age by elapsed time before emission"
            );
            assert!(rt.block_on(dual_stream.next()).is_none());

            // Advancing past the cached answer's remaining TTL between pulls
            // saturates the second emitted answer's `ttl` at `Duration::ZERO`.
            let mut dual_saturate = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "dual-family-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Any,
                    selection: EndpointSelection::Initial,
                    timeout: None,
                },
            );
            let sat_first = rt.block_on(dual_saturate.next()).unwrap().unwrap();
            assert!(matches!(sat_first.outcome, EndpointOutcome::Addresses(_)));
            rt.advance(Duration::from_secs(120));
            let saturated_second = rt.block_on(dual_saturate.next()).unwrap().unwrap();
            assert_ne!(saturated_second.families, sat_first.families);
            assert!(matches!(
                saturated_second.outcome,
                EndpointOutcome::Addresses(_)
            ));
            assert_eq!(saturated_second.ttl, Some(Duration::ZERO));
            assert!(rt.block_on(dual_saturate.next()).is_none());

            // 3c. Direct `drive_endpoints` with a finite `query.timeout` stops
            //     cleanly (`None`) instead of emitting a second queued answer
            //     after the consumer lets the timeout expire between pulls.
            let mut warm_bounded = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "dual-timeout-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Any,
                    selection: EndpointSelection::Initial,
                    timeout: None,
                },
            );
            assert!(rt.block_on(warm_bounded.next()).is_some());
            assert!(rt.block_on(warm_bounded.next()).is_some());
            assert!(rt.block_on(warm_bounded.next()).is_none());

            let mut bounded_dual = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "dual-timeout-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Any,
                    selection: EndpointSelection::Initial,
                    timeout: Some(Duration::from_secs(2)),
                },
            );
            let first_bounded = rt.block_on(bounded_dual.next()).unwrap().unwrap();
            assert!(matches!(
                first_bounded.outcome,
                EndpointOutcome::Addresses(_)
            ));
            rt.advance(Duration::from_secs(5));
            assert!(
                rt.block_on(bounded_dual.next()).is_none(),
                "queued EmitAnswer must not be delivered after query.timeout elapsed"
            );
            assert_eq!(rt.pending_timers(), 0);

            // 4. Advance virtual clock within 5s of host `Instant::MAX`:
            //    relative `ttl` still reports exact 45s / 75s without overflowing
            //    host `Instant`; at `host_max`, a hanging query parks cleanly with
            //    zero timers and zero self-wakes.
            assert!(state.anchored_timeline().is_some());
            let host_max = {
                let probe = crate::runtime::fake::FakeClock::new();
                probe.advance(Duration::MAX);
                probe.now()
            };
            let near_max = host_max - Duration::from_secs(5);
            rt.advance(near_max.saturating_duration_since(FakeRuntime::now()));
            assert_eq!(FakeRuntime::now(), near_max);

            let mut max_stream = drive_endpoints::<TimedMockTransport>(
                Arc::clone(&state),
                EndpointQuery {
                    host: "near-max-ep.test.".to_owned(),
                    port: 443,
                    address_family: AddressFamily::Ipv4Only,
                    selection: EndpointSelection::Initial,
                    timeout: None,
                },
            );
            let near_max_ep = rt.block_on(max_stream.next()).unwrap().unwrap();
            assert!(rt.block_on(max_stream.next()).is_none());
            assert_eq!(near_max_ep.ttl, Some(Duration::from_secs(45)));

            let near_max_sb = rt
                .block_on(run_service_binding::<TimedMockTransport>(
                    Arc::clone(&state),
                    ServiceBindingQuery::https("near-max-sb.test.", 443),
                    None,
                ))
                .unwrap();
            assert_eq!(near_max_sb.ttl, Some(Duration::from_secs(75)));

            rt.advance(Duration::from_secs(5));
            assert_eq!(FakeRuntime::now(), host_max);
            with_scripted_cfg(
                ScriptedConfig {
                    sleep: ScriptedSleepMode::FakeClock,
                    connect: ScriptedConnectMode::Hang,
                    send: ScriptedSendMode::Hang,
                },
                || {
                    let waker_counter = CountingWaker::new();
                    let waker = Waker::from(Arc::clone(&waker_counter));
                    let mut cx = Context::from_waker(&waker);
                    let mut hanging = pin!(drive_lookup_machine::<ScriptedTransport>(
                        Arc::clone(&state),
                        DriverMode::Resolve(
                            ResolveRequest::new("at-host-max.test.", 443)
                                .with_address_family(AddressFamily::Ipv4Only),
                        ),
                        None,
                    ));
                    assert!(hanging.as_mut().poll(&mut cx).is_pending());
                    assert_eq!(
                        rt.pending_timers(),
                        0,
                        "unreachable attempt timeout at Instant::MAX must park without arming"
                    );
                    assert_eq!(
                        waker_counter.count(),
                        0,
                        "parking at Instant::MAX must not self-wake or busy-spin"
                    );
                },
            );
            assert_eq!(rt.pending_timers(), 0);
        });
    }

    #[test]
    fn mdns_driver_dual_stack_multi_interface_rfc6762_filters_and_virtual_timeouts() {
        type SimMdnsAutoReply =
            Box<dyn Fn(&[u8], SocketAddr) -> Option<(bool, SocketAddr, Vec<u8>)>>;
        type SimUdpAutoReply = Box<dyn Fn(&[u8]) -> Option<Vec<u8>>>;

        #[derive(Default)]
        struct SimMdnsState {
            interfaces: MdnsInterfaceSnapshot,
            v4_ifaces_set: Vec<Ipv4Addr>,
            v6_ifaces_set: Vec<u32>,
            sent_targets: Vec<SocketAddr>,
            v4_replies: VecDeque<io::Result<(SocketAddr, Vec<u8>)>>,
            v6_replies: VecDeque<io::Result<(SocketAddr, Vec<u8>)>>,
            udp_replies: VecDeque<io::Result<Vec<u8>>>,
            fail_v6_bind: bool,
            fail_set_if_v4: bool,
            fail_set_if_v6: bool,
            short_send: bool,
            auto_reply: Option<SimMdnsAutoReply>,
            udp_auto_reply: Option<SimUdpAutoReply>,
        }

        thread_local! {
            static MDNS_SIM: RefCell<SimMdnsState> = RefCell::new(SimMdnsState::default());
        }

        struct SimMdnsSock {
            is_ipv6: bool,
        }

        struct SimMdnsTransport;

        impl DnsTransport for SimMdnsTransport {
            type UdpSocket = SimMdnsSock;
            type Sleep = FakeSleep;
            type TcpStream = AsyncIoTcpStream;

            fn now() -> Instant {
                FakeRuntime::now()
            }

            fn system_time() -> SystemTime {
                FakeRuntime::system_time()
            }

            fn sleep_until(deadline: Instant) -> Self::Sleep {
                FakeRuntime::sleep_until(deadline)
            }

            async fn udp_connect(_server: SocketAddr) -> io::Result<Self::UdpSocket> {
                Ok(SimMdnsSock { is_ipv6: false })
            }

            async fn udp_send(
                _sock: &Self::UdpSocket,
                packet: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                MDNS_SIM.with(|s| {
                    let mut st = s.borrow_mut();
                    if let Some(reply) = st.udp_auto_reply.as_ref().and_then(|f| f(&packet)) {
                        st.udp_replies.push_back(Ok(reply));
                    }
                });
                (Ok(packet.len()), packet)
            }

            async fn udp_recv(
                _sock: &Self::UdpSocket,
                mut buf: Vec<u8>,
            ) -> (io::Result<usize>, Vec<u8>) {
                let next = MDNS_SIM.with(|s| s.borrow_mut().udp_replies.pop_front());
                match next {
                    Some(Ok(bytes)) => {
                        buf.clear();
                        buf.extend_from_slice(&bytes);
                        (Ok(bytes.len()), buf)
                    }
                    Some(Err(err)) => (Err(err), buf),
                    None => pending().await,
                }
            }

            async fn mdns_bind(family: IpFamily) -> io::Result<Self::UdpSocket> {
                let is_ipv6 = family == IpFamily::V6;
                let fail = MDNS_SIM.with(|s| is_ipv6 && s.borrow().fail_v6_bind);
                if fail {
                    return Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "simulated ipv6 disabled",
                    ));
                }
                Ok(SimMdnsSock { is_ipv6 })
            }

            fn mdns_set_multicast_if_v4(
                _sock: &Self::UdpSocket,
                iface: Ipv4Addr,
            ) -> io::Result<()> {
                let fail = MDNS_SIM.with(|s| {
                    let mut st = s.borrow_mut();
                    st.v4_ifaces_set.push(iface);
                    st.fail_set_if_v4
                });
                if fail {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "simulated v4 multicast if error",
                    ));
                }
                Ok(())
            }

            fn mdns_set_multicast_if_v6(_sock: &Self::UdpSocket, if_index: u32) -> io::Result<()> {
                let fail = MDNS_SIM.with(|s| {
                    let mut st = s.borrow_mut();
                    st.v6_ifaces_set.push(if_index);
                    st.fail_set_if_v6
                });
                if fail {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "simulated v6 multicast if error",
                    ));
                }
                Ok(())
            }

            async fn mdns_send_to(
                _sock: &Self::UdpSocket,
                packet: Vec<u8>,
                target: SocketAddr,
            ) -> (io::Result<usize>, Vec<u8>) {
                let short = MDNS_SIM.with(|s| {
                    let mut st = s.borrow_mut();
                    st.sent_targets.push(target);
                    if let Some(reply) = st.auto_reply.as_ref().and_then(|f| f(&packet, target)) {
                        if reply.0 {
                            st.v6_replies.push_back(Ok((reply.1, reply.2)));
                        } else {
                            st.v4_replies.push_back(Ok((reply.1, reply.2)));
                        }
                    }
                    st.short_send
                });
                if short {
                    return (Ok(packet.len().saturating_sub(1)), packet);
                }
                (Ok(packet.len()), packet)
            }

            async fn mdns_recv_from(
                sock: &Self::UdpSocket,
                mut buf: Vec<u8>,
            ) -> (io::Result<(usize, SocketAddr)>, Vec<u8>) {
                let next = MDNS_SIM.with(|s| {
                    let mut st = s.borrow_mut();
                    if sock.is_ipv6 {
                        st.v6_replies.pop_front()
                    } else {
                        st.v4_replies.pop_front()
                    }
                });
                match next {
                    Some(Ok((from, bytes))) => {
                        buf.clear();
                        buf.extend_from_slice(&bytes);
                        (Ok((bytes.len(), from)), buf)
                    }
                    Some(Err(err)) => (Err(err), buf),
                    None => pending().await,
                }
            }

            fn mdns_interfaces_override() -> Option<MdnsInterfaceSnapshot> {
                Some(MDNS_SIM.with(|s| s.borrow().interfaces.clone()))
            }

            async fn tcp_exchange(
                _server: SocketAddr,
                _query: FramedDnsQuery,
            ) -> Result<Vec<u8>, DnsError> {
                Err(DnsError::UnsupportedTransport)
            }

            async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "mdns only"))
            }
        }

        let build_reply = |packet: &[u8], rdata: Rdata| {
            let req = decode_message(packet, WireMode::Multicast).unwrap();
            let q = req.questions[0].clone();
            let msg = Message {
                header: Header {
                    id: req.header.id,
                    qr: true,
                    opcode: Opcode::Query,
                    aa: true,
                    tc: false,
                    rd: false,
                    ra: false,
                    z: false,
                    ad: false,
                    cd: false,
                    rcode: Rcode::NoError,
                    qdcount: 1,
                    ancount: 1,
                    nscount: 0,
                    arcount: 0,
                },
                questions: vec![q.clone()],
                answers: vec![Record::new(q.qname, DnsClass::In, 120, rdata)],
                authorities: Vec::new(),
                additionals: Vec::new(),
                edns: None,
            };
            encode_message(&msg, WireMode::Multicast).unwrap()
        };

        // 1. Dual-stack + multi-interface fan-out: off-link IPv4 and non-5353
        //    spoof bursts are silently discarded while an IPv6 link-local reply
        //    resolves immediately without waiting for IPv4 timeout and preserves
        //    `scope_id`.
        //= references/rfc/rfc6762.txt#section-20
        //= type=test
        //# A dual-stack (v4/v6) host can participate in both ".local." zones,
        //# and should register its name(s) and perform its lookups both using
        //# IPv4 and IPv6.  This enables it to reach, and be reached by, both
        //# IPv4-only and IPv6-only hosts.
        FakeRuntime::enter(|rt| {
            MDNS_SIM.with(|s| {
                let mut st = s.borrow_mut();
                *st = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![
                            Ipv4Subnet {
                                addr: Ipv4Addr::new(192, 168, 1, 10),
                                prefix_len: 24,
                                if_index: 2,
                                ipv6_scope_id: 2,
                            },
                            Ipv4Subnet {
                                addr: Ipv4Addr::new(10, 0, 0, 10),
                                prefix_len: 24,
                                if_index: 3,
                                ipv6_scope_id: 3,
                            },
                        ],
                        ipv6: vec![
                            Ipv6Prefix {
                                addr: "fe80::1".parse().unwrap(),
                                prefix_len: 64,
                                if_index: 2,
                            },
                            Ipv6Prefix {
                                addr: "fe80::2".parse().unwrap(),
                                prefix_len: 64,
                                if_index: 3,
                            },
                        ],
                    },
                    auto_reply: Some(Box::new(move |pkt, target| {
                        if target == MDNS_IPV4_ADDR {
                            // Queue off-link spoof on v4 (must be silently ignored per §11).
                            let spoof =
                                build_reply(pkt, Rdata::Aaaa("2001:db8::bad".parse().unwrap()));
                            return Some((false, "8.8.8.8:5353".parse().unwrap(), spoof));
                        }
                        if target == MDNS_IPV6_ADDR {
                            // Genuine link-local v6 responder on interface 3.
                            let good = build_reply(pkt, Rdata::Aaaa("fe80::cafe".parse().unwrap()));
                            let from = SocketAddr::V6(SocketAddrV6::new(
                                "fe80::cafe".parse().unwrap(),
                                5353,
                                0,
                                3,
                            ));
                            return Some((true, from, good));
                        }
                        None
                    })),
                    ..SimMdnsState::default()
                };
                // Also pre-seed transient recv errors (`ConnectionReset`,
                // `Interrupted`, `ConnectionRefused`), a spoofed VPN `fe80::%12`
                // reply (excluded scope_id), and a burst of 20 non-5353 spoof
                // packets to verify socket survival, §11 scope filtering, and
                // cooperative yielding without stalling.
                st.v4_replies
                    .push_back(Err(io::Error::new(io::ErrorKind::ConnectionReset, "icmp")));
                st.v4_replies
                    .push_back(Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")));
                st.v6_replies.push_back(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "refused",
                )));
                st.v6_replies.push_back(Ok((
                    SocketAddr::V6(SocketAddrV6::new(
                        "fe80::dead:beef".parse().unwrap(),
                        5353,
                        0,
                        12,
                    )),
                    vec![0u8; 24],
                )));
                for _ in 0..20 {
                    st.v4_replies
                        .push_back(Ok(("192.168.1.99:5354".parse().unwrap(), vec![0u8; 24])));
                }
            });

            let config = DnsConfig::default()
                .with_lookup_order([LookupSource::Dns])
                .with_mdns(MdnsPolicy::Rfc6762)
                .with_address_selection(false);
            let state = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config,
                    hosts: HostsTable::default(),
                },
                16,
            );
            let addrs = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state,
                    ResolveRequest::new("v6only.local.", 443)
                        .with_address_family(AddressFamily::Ipv6Only),
                    None,
                ))
                .unwrap();
            assert_eq!(
                addrs,
                vec![SocketAddr::V6(SocketAddrV6::new(
                    "fe80::cafe".parse().unwrap(),
                    443,
                    0,
                    3,
                ))]
            );
            MDNS_SIM.with(|s| {
                let st = s.borrow();
                assert_eq!(
                    st.v4_ifaces_set,
                    vec![Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::new(10, 0, 0, 10)]
                );
                assert_eq!(st.v6_ifaces_set, vec![2, 3]);
                assert!(st.sent_targets.contains(&MDNS_IPV4_ADDR));
                assert!(st.sent_targets.contains(&MDNS_IPV6_ADDR));
            });

            // 2. Single-stack resilience: IPv6 bind failure does not break IPv4 mDNS.
            MDNS_SIM.with(|s| {
                let mut st = s.borrow_mut();
                *st = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 2,
                            ipv6_scope_id: 2,
                        }],
                        ipv6: Vec::new(),
                    },
                    fail_v6_bind: true,
                    auto_reply: Some(Box::new(move |pkt, target| {
                        (target == MDNS_IPV4_ADDR).then(|| {
                            let good = build_reply(pkt, Rdata::A(Ipv4Addr::new(192, 168, 1, 77)));
                            (false, "192.168.1.77:5353".parse().unwrap(), good)
                        })
                    })),
                    ..SimMdnsState::default()
                };
            });
            let state_v4 = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_mdns(MdnsPolicy::Rfc6762)
                        .with_address_selection(false),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let addrs_v4 = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state_v4,
                    ResolveRequest::new("v4only.local.", 80)
                        .with_address_family(AddressFamily::Ipv4Only),
                    None,
                ))
                .unwrap();
            assert_eq!(
                addrs_v4,
                vec!["192.168.1.77:80".parse::<SocketAddr>().unwrap()]
            );

            // 3. Deterministic 1s retry + 2s timeout on FakeRuntime (dual-stack:
            //    verifies sibling socket cancellation + single timeout delivery).
            MDNS_SIM.with(|s| {
                *s.borrow_mut() = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 2,
                            ipv6_scope_id: 2,
                        }],
                        ipv6: vec![Ipv6Prefix {
                            addr: "fe80::1".parse().unwrap(),
                            prefix_len: 64,
                            if_index: 2,
                        }],
                    },
                    ..SimMdnsState::default()
                };
            });
            let state_to = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_mdns(MdnsPolicy::Rfc6762)
                        .with_address_selection(false),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let start_t = FakeRuntime::now();
            let err = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state_to,
                    ResolveRequest::new("missing.local.", 80)
                        .with_address_family(AddressFamily::Ipv4Only),
                    None,
                ))
                .unwrap_err();
            assert_eq!(err.dns(), Some(&DnsError::TimedOut));
            assert_eq!(
                FakeRuntime::now().duration_since(start_t),
                Duration::from_secs(2)
            );
            MDNS_SIM.with(|s| {
                assert_eq!(
                    s.borrow().sent_targets.len(),
                    4,
                    "dual-stack must send v4+v6 initial + v4+v6 single retry"
                );
            });

            // 3b. Dual-stack sibling survival: fatal recv TransportError on v4
            //     does not abort the healthy v6 sibling socket.
            MDNS_SIM.with(|s| {
                let mut st = s.borrow_mut();
                *st = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 2,
                            ipv6_scope_id: 2,
                        }],
                        ipv6: vec![Ipv6Prefix {
                            addr: "fe80::1".parse().unwrap(),
                            prefix_len: 64,
                            if_index: 2,
                        }],
                    },
                    auto_reply: Some(Box::new(move |pkt, target| {
                        (target == MDNS_IPV6_ADDR).then(|| {
                            let good = build_reply(pkt, Rdata::A(Ipv4Addr::new(192, 168, 1, 88)));
                            let from = SocketAddr::V6(SocketAddrV6::new(
                                "fe80::88".parse().unwrap(),
                                5353,
                                0,
                                2,
                            ));
                            (true, from, good)
                        })
                    })),
                    ..SimMdnsState::default()
                };
                st.v4_replies.push_back(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "fatal v4",
                )));
            });
            let state_sib = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_mdns(MdnsPolicy::Rfc6762)
                        .with_address_selection(false),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let sib_addrs = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state_sib,
                    ResolveRequest::new("v6survives.local.", 80)
                        .with_address_family(AddressFamily::Ipv4Only),
                    None,
                ))
                .unwrap();
            assert_eq!(
                sib_addrs,
                vec!["192.168.1.88:80".parse::<SocketAddr>().unwrap()]
            );

            // 4. Dual-stack IPv4 responder answering `AAAA fe80::...` infers
            //    unambiguous IPv6 `scope_id` (distinct from IPv4 `if_index`,
            //    matching Windows `Ipv6IfIndex`).
            MDNS_SIM.with(|s| {
                *s.borrow_mut() = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 7,
                            ipv6_scope_id: 17,
                        }],
                        ipv6: Vec::new(),
                    },
                    auto_reply: Some(Box::new(move |pkt, target| {
                        (target == MDNS_IPV4_ADDR).then(|| {
                            let good = build_reply(pkt, Rdata::Aaaa("fe80::beef".parse().unwrap()));
                            (false, "192.168.1.77:5353".parse().unwrap(), good)
                        })
                    })),
                    ..SimMdnsState::default()
                };
            });
            let state_infer = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_mdns(MdnsPolicy::Rfc6762)
                        .with_address_selection(false),
                    hosts: HostsTable::default(),
                },
                16,
            );
            let inferred_addrs = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state_infer,
                    ResolveRequest::new("v4reply-v6ll.local.", 443)
                        .with_address_family(AddressFamily::Ipv6Only),
                    None,
                ))
                .unwrap();
            assert_eq!(
                inferred_addrs,
                vec![SocketAddr::V6(SocketAddrV6::new(
                    "fe80::beef".parse().unwrap(),
                    443,
                    0,
                    17,
                ))]
            );

            // 5. Empty interface snapshot fails fast with `NetworkUnreachable`
            //    (zero virtual timeout wait, zero dead multicast sends).
            MDNS_SIM.with(|s| {
                *s.borrow_mut() = SimMdnsState::default();
            });
            let state_empty_if = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_mdns(MdnsPolicy::Rfc6762)
                        .with_address_selection(false),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let empty_t = FakeRuntime::now();
            let empty_err = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state_empty_if,
                    ResolveRequest::new("noifaces.local.", 80)
                        .with_address_family(AddressFamily::Ipv4Only),
                    None,
                ))
                .unwrap_err();
            assert!(
                matches!(
                    empty_err.dns(),
                    Some(DnsError::AllServersFailed { last_failure, .. })
                        if matches!(
                            **last_failure,
                            DnsError::Io {
                                kind: io::ErrorKind::NetworkUnreachable,
                                ..
                            }
                        )
                ),
                "empty interface snapshot must fail fast with NetworkUnreachable, got {empty_err:?}"
            );
            assert_eq!(
                FakeRuntime::now().duration_since(empty_t),
                Duration::ZERO,
                "empty interface snapshot must not wait for 2s timeout"
            );
            MDNS_SIM.with(|s| {
                assert!(s.borrow().sent_targets.is_empty());
            });

            // 6. Default-interface IPv6 multicast fallback (`if_index == 0`),
            //    `set_multicast_if_v4` error resilience, and short-send `WriteZero`.
            MDNS_SIM.with(|s| {
                *s.borrow_mut() = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 2,
                            ipv6_scope_id: 2,
                        }],
                        ipv6: vec![Ipv6Prefix {
                            addr: "fe80::1".parse().unwrap(),
                            prefix_len: 64,
                            if_index: 0,
                        }],
                    },
                    fail_set_if_v4: true,
                    auto_reply: Some(Box::new(move |pkt, target| {
                        (target == MDNS_IPV6_ADDR).then(|| {
                            let good = build_reply(pkt, Rdata::Aaaa("fe80::7777".parse().unwrap()));
                            let from = SocketAddr::V6(SocketAddrV6::new(
                                "fe80::7777".parse().unwrap(),
                                5353,
                                0,
                                0,
                            ));
                            (true, from, good)
                        })
                    })),
                    ..SimMdnsState::default()
                };
            });
            let state_v6_def = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_mdns(MdnsPolicy::Rfc6762)
                        .with_address_selection(false),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let def_addrs = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state_v6_def,
                    ResolveRequest::new("v6default.local.", 80)
                        .with_address_family(AddressFamily::Ipv6Only),
                    None,
                ))
                .unwrap();
            assert_eq!(
                def_addrs,
                vec!["[fe80::7777]:80".parse::<SocketAddr>().unwrap()]
            );

            // Short send across all interfaces fails with `WriteZero`.
            MDNS_SIM.with(|s| {
                *s.borrow_mut() = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 2,
                            ipv6_scope_id: 2,
                        }],
                        ipv6: Vec::new(),
                    },
                    short_send: true,
                    ..SimMdnsState::default()
                };
            });
            let state_short = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_mdns(MdnsPolicy::Rfc6762)
                        .with_address_selection(false),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let short_err = rt
                .block_on(run_resolve::<SimMdnsTransport>(
                    state_short,
                    ResolveRequest::new("short.local.", 80)
                        .with_address_family(AddressFamily::Ipv4Only),
                    None,
                ))
                .unwrap_err();
            assert!(matches!(
                short_err.dns(),
                Some(DnsError::AllServersFailed { last_failure, .. })
                    if matches!(**last_failure, DnsError::Io { kind: io::ErrorKind::WriteZero, .. })
            ));

            // 7. Mixed protected-unicast (`trust_ad = true`) search candidate
            //    returning `NXDOMAIN` followed by unprotected `.local.` mDNS
            //    timeout MUST reset `protected_dns` to `false` (RFC 9460 §3.1 +
            //    RFC 6762 §21), whereas AliasMode crossing from `.local.` into
            //    a protected `trust_ad` route MUST re-latch `protected_dns = true`.
            let build_rcode_reply = |packet: &[u8], rcode: Rcode| {
                let req = decode_message(packet, WireMode::Unicast).unwrap();
                let msg = Message {
                    header: Header {
                        id: req.header.id,
                        qr: true,
                        opcode: Opcode::Query,
                        aa: true,
                        tc: false,
                        rd: req.header.rd,
                        ra: true,
                        z: false,
                        ad: true,
                        cd: false,
                        rcode,
                        qdcount: req.questions.len() as u16,
                        ancount: 0,
                        nscount: 0,
                        arcount: 0,
                    },
                    questions: req.questions,
                    answers: Vec::new(),
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                    edns: None,
                };
                encode_message(&msg, WireMode::Unicast).unwrap()
            };

            MDNS_SIM.with(|s| {
                *s.borrow_mut() = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 2,
                            ipv6_scope_id: 2,
                        }],
                        ipv6: Vec::new(),
                    },
                    udp_auto_reply: Some(Box::new(move |pkt| {
                        Some(build_rcode_reply(pkt, Rcode::NxDomain))
                    })),
                    ..SimMdnsState::default()
                };
            });
            let mixed_cfg =
                DnsConfig::from_name_servers([
                    NameServer::udp("192.0.2.53:53".parse().unwrap()).unwrap()
                ])
                .with_lookup_order([LookupSource::Dns])
                .with_search(["corp.example.test", "local"])
                .with_trust_ad(true)
                .with_mdns(MdnsPolicy::Rfc6762);
            let mixed_state = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: mixed_cfg.clone(),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let protected_flag = Arc::new(AtomicBool::new(false));
            let sb_err = rt
                .block_on(run_service_binding::<SimMdnsTransport>(
                    mixed_state,
                    ServiceBindingQuery::https("myprinter", 443),
                    Some(Arc::clone(&protected_flag)),
                ))
                .unwrap_err();
            assert_eq!(sb_err.dns(), Some(&DnsError::TimedOut));
            assert!(
                !protected_flag.load(Ordering::Acquire),
                "mDNS timeout after protected NXDOMAIN must NOT keep protected_dns latched"
            );

            // Cross-scope AliasMode (`evil.local.` -> `bank.example.test.` on
            // protected `trust_ad` upstream returning `SERVFAIL`) MUST latch
            // `protected_dns == true`.
            MDNS_SIM.with(|s| {
                *s.borrow_mut() = SimMdnsState {
                    interfaces: MdnsInterfaceSnapshot {
                        ipv4: vec![Ipv4Subnet {
                            addr: Ipv4Addr::new(192, 168, 1, 10),
                            prefix_len: 24,
                            if_index: 2,
                            ipv6_scope_id: 2,
                        }],
                        ipv6: Vec::new(),
                    },
                    auto_reply: Some(Box::new(move |pkt, target| {
                        (target == MDNS_IPV4_ADDR).then(|| {
                            let alias = build_reply(
                                pkt,
                                Rdata::Https(SvcbRecord::alias(
                                    Name::from_ascii("bank.example.test.").unwrap(),
                                )),
                            );
                            (false, "192.168.1.50:5353".parse().unwrap(), alias)
                        })
                    })),
                    udp_auto_reply: Some(Box::new(move |pkt| {
                        let req = decode_message(pkt, WireMode::Unicast).unwrap();
                        let bank = Name::from_ascii("bank.example.test.").unwrap();
                        let rcode = if req.questions[0].qname.eq_ignore_ascii_case(&bank) {
                            Rcode::ServFail
                        } else {
                            Rcode::NxDomain
                        };
                        Some(build_rcode_reply(pkt, rcode))
                    })),
                    ..SimMdnsState::default()
                };
            });
            let alias_state = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: mixed_cfg,
                    hosts: HostsTable::default(),
                },
                0,
            );
            let alias_protected = Arc::new(AtomicBool::new(false));
            let alias_err = rt
                .block_on(run_service_binding::<SimMdnsTransport>(
                    alias_state,
                    ServiceBindingQuery::https("evil", 443),
                    Some(Arc::clone(&alias_protected)),
                ))
                .unwrap_err();
            assert!(alias_err.is_dns());
            assert!(
                alias_protected.load(Ordering::Acquire),
                "cross-scope AliasMode failing on protected upstream must latch protected_dns"
            );

            // 8. Synchronous failure on a protected candidate (`trust_ad = true`
            //    with empty name servers transitioning straight to `Completed`)
            //    MUST preserve `protected_dns == true` instead of wiping it.
            let empty_protected_state = DnsResolverState::from_snapshot_for_harness(
                SystemConfigSnapshot {
                    config: DnsConfig::default()
                        .with_lookup_order([LookupSource::Dns])
                        .with_trust_ad(true),
                    hosts: HostsTable::default(),
                },
                0,
            );
            let sync_protected = Arc::new(AtomicBool::new(false));
            let sync_err = rt
                .block_on(run_service_binding::<SimMdnsTransport>(
                    empty_protected_state,
                    ServiceBindingQuery::https("bank.example.test.", 443),
                    Some(Arc::clone(&sync_protected)),
                ))
                .unwrap_err();
            assert!(sync_err.is_dns());
            assert!(
                sync_protected.load(Ordering::Acquire),
                "synchronous protected candidate failure transitioning to Completed must keep protected_dns == true"
            );
        });
    }

    #[test]
    fn mdns_interface_cache_coalesces_refreshes_honors_ttl_and_survives_cancellation() {
        fn poll_offloaded<F: Future>(fut: F) -> F::Output {
            let mut fut = pin!(fut);
            let waker = Waker::from(CountingWaker::new());
            let mut cx = Context::from_waker(&waker);
            let start = Instant::now();
            loop {
                if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) {
                    return val;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "off-executor MdnsInterfaceCache future did not complete within 5s"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        type FakeAsyncIoTransport = AsyncIoTransport<FakeRuntime>;

        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicBool::new(false));
        let gate: Arc<Mutex<Option<Arc<std::sync::Barrier>>>> = Arc::new(Mutex::new(None));
        let make_loader = {
            let calls = Arc::clone(&calls);
            let started = Arc::clone(&started);
            let gate = Arc::clone(&gate);
            move || {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                started.store(true, Ordering::Release);
                let barrier = gate.lock().clone();
                if let Some(b) = barrier {
                    b.wait();
                }
                MdnsInterfaceSnapshot {
                    ipv4: vec![Ipv4Subnet {
                        addr: Ipv4Addr::new(192, 168, 1, n as u8),
                        prefix_len: 24,
                        if_index: n as u32,
                        ipv6_scope_id: n as u32,
                    }],
                    ipv6: Vec::new(),
                }
            }
        };

        let cache = Arc::new(MdnsInterfaceCache::new());

        FakeRuntime::enter(|rt| {
            let timeline = Timeline::new(FakeRuntime::now());
            let store_clock = StoreClock::Transport(timeline);
            let dl = MonoDeadline::new(
                timeline,
                MonoTime::ZERO.saturating_add(Duration::from_secs(10)),
            );

            // 1. Concurrent cold refresh coalescing + mid-refresh cancellation:
            //    wait until worker thread has actually started before dropping
            //    Task 1 so cold thread-pool scheduling cannot cancel before start;
            //    Task 2 coalesces onto the single OS call and receives the
            //    snapshot committed by `PendingMdnsRefresh::drop`.
            let barrier = Arc::new(std::sync::Barrier::new(2));
            *gate.lock() = Some(Arc::clone(&barrier));

            let mut f1 = Box::pin(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(&cache, dl, store_clock, make_loader.clone()));
            let mut f2 = Box::pin(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(&cache, dl, store_clock, make_loader.clone()));
            let waker = CountingWaker::new();
            let raw_waker = Waker::from(waker);
            let mut cx = Context::from_waker(&raw_waker);

            assert!(f1.as_mut().poll(&mut cx).is_pending());
            assert!(f2.as_mut().poll(&mut cx).is_pending());
            let wait_start = Instant::now();
            while !started.load(Ordering::Acquire) {
                assert!(
                    wait_start.elapsed() < Duration::from_secs(5),
                    "off-executor loader did not start within 5s"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(f1);
            barrier.wait();
            *gate.lock() = None;

            let snap2 = poll_offloaded(f2).expect("coalesced waiter must receive snapshot");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(snap2.ipv4[0].addr, Ipv4Addr::new(192, 168, 1, 1));

            // 2. Warm hit within 2s TTL performs zero extra loader calls.
            rt.advance(Duration::from_secs(1));
            let snap_warm = poll_offloaded(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(
                &cache, dl, store_clock, make_loader.clone()
            ))
            .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(snap_warm.ipv4[0].addr, Ipv4Addr::new(192, 168, 1, 1));

            // 3. Past 2s TTL triggers a fresh off-executor load.
            rt.advance(Duration::from_secs(2));
            let snap_fresh = poll_offloaded(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(
                &cache, dl, store_clock, make_loader.clone()
            ))
            .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert_eq!(snap_fresh.ipv4[0].addr, Ipv4Addr::new(192, 168, 1, 2));

            // 4. Backward clock step (`started_at < last_refreshed`) must
            //    invalidate freshness rather than pinning a stale snapshot.
            {
                let mut inner = cache.inner.lock();
                inner.last_refreshed = Some(MonoTime::ZERO.saturating_add(Duration::from_secs(60)));
            }
            let snap_back = poll_offloaded(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(
                &cache, dl, store_clock, make_loader.clone()
            ))
            .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 3);
            assert_eq!(snap_back.ipv4[0].addr, Ipv4Addr::new(192, 168, 1, 3));

            // 5. Simulated pre-start leader cancellation: a follower parked on
            //    `in_flight == true` with `snapshot == None` wakes when
            //    `MdnsRefreshGuard::drop` clears `in_flight` and promotes
            //    itself to leader instead of returning an empty snapshot.
            let cache2 = Arc::new(MdnsInterfaceCache::new());
            let synthetic_guard = {
                let mut inner = cache2.inner.lock();
                inner.in_flight = true;
                MdnsRefreshGuard {
                    owner: Arc::downgrade(&cache2),
                    started_at: MonoTime::ZERO,
                    completed: false,
                }
            };
            let mut follower = Box::pin(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(&cache2, dl, store_clock, make_loader));
            assert!(follower.as_mut().poll(&mut cx).is_pending());
            drop(synthetic_guard);
            let snap_promoted =
                poll_offloaded(follower).expect("follower must promote to leader and succeed");
            assert_eq!(calls.load(Ordering::SeqCst), 4);
            assert_eq!(snap_promoted.ipv4[0].addr, Ipv4Addr::new(192, 168, 1, 4));
        });
    }

    #[test]
    fn mdns_interface_cache_ttl_tracks_store_clock_domain() {
        use std::sync::atomic::AtomicUsize;

        use crate::clock::OnceMonoClock;
        use crate::dns::driver::transport::AsyncIoTransport;
        use crate::dns::mdns::Ipv4Subnet;
        use crate::runtime::RuntimeCompletion as _;
        use crate::runtime::fake::{FakeRuntime, poll_external_io};

        type FakeAsyncIoTransport = AsyncIoTransport<FakeRuntime>;

        let rt_calls = Arc::new(AtomicUsize::new(0));
        let rt_loader = {
            let calls = Arc::clone(&rt_calls);
            move || {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                MdnsInterfaceSnapshot {
                    ipv4: vec![Ipv4Subnet {
                        addr: Ipv4Addr::new(10, 0, 0, n as u8),
                        prefix_len: 24,
                        if_index: n as u32,
                        ipv6_scope_id: n as u32,
                    }],
                    ipv6: Vec::new(),
                }
            }
        };
        let sys_calls = Arc::new(AtomicUsize::new(0));
        let sys_loader = {
            let calls = Arc::clone(&sys_calls);
            move || {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                MdnsInterfaceSnapshot {
                    ipv4: vec![Ipv4Subnet {
                        addr: Ipv4Addr::new(10, 1, 0, n as u8),
                        prefix_len: 24,
                        if_index: n as u32,
                        ipv6_scope_id: n as u32,
                    }],
                    ipv6: Vec::new(),
                }
            }
        };

        let rt_cache = Arc::new(MdnsInterfaceCache::new());
        let sys_cache = Arc::new(MdnsInterfaceCache::new());
        let once_rt_clock = OnceMonoClock::for_runtime::<FakeRuntime>();

        FakeRuntime::enter(|rt| {
            let timeline = Timeline::new(FakeRuntime::now());
            let dl = || {
                MonoDeadline::new(
                    timeline,
                    timeline
                        .at(FakeRuntime::now())
                        .saturating_add(Duration::from_secs(10)),
                )
            };

            let rt_store_clock = StoreClock::Mono(once_rt_clock.resolve());
            let sys_store_clock = StoreClock::Mono(MonoClock::system());

            // 1. Runtime-bound `StoreClock`: expires after +2s virtual advance.
            let s1 = poll_external_io(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(
                &rt_cache, dl(), rt_store_clock, rt_loader.clone()
            ))
            .unwrap();
            assert_eq!(rt_calls.load(Ordering::SeqCst), 1);
            assert_eq!(s1.ipv4[0].addr, Ipv4Addr::new(10, 0, 0, 1));

            rt.advance(Duration::from_secs(1));
            let s2 = rt
                .block_on(MdnsInterfaceCache::get_or_refresh_with::<
                    FakeAsyncIoTransport,
                    _,
                >(
                    &rt_cache, dl(), rt_store_clock, rt_loader.clone()
                ))
                .unwrap();
            assert_eq!(rt_calls.load(Ordering::SeqCst), 1);
            assert_eq!(s2.ipv4[0].addr, Ipv4Addr::new(10, 0, 0, 1));

            rt.advance(Duration::from_secs(1));
            let s3 = poll_external_io(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(&rt_cache, dl(), rt_store_clock, rt_loader))
            .unwrap();
            assert_eq!(rt_calls.load(Ordering::SeqCst), 2);
            assert_eq!(s3.ipv4[0].addr, Ipv4Addr::new(10, 0, 0, 2));

            // 2. SystemClock `StoreClock`: stays fresh across +10s virtual jump.
            let k1 = poll_external_io(MdnsInterfaceCache::get_or_refresh_with::<
                FakeAsyncIoTransport,
                _,
            >(
                &sys_cache, dl(), sys_store_clock, sys_loader.clone()
            ))
            .unwrap();
            assert_eq!(sys_calls.load(Ordering::SeqCst), 1);
            assert_eq!(k1.ipv4[0].addr, Ipv4Addr::new(10, 1, 0, 1));

            rt.advance(Duration::from_secs(10));
            let k2 = rt
                .block_on(MdnsInterfaceCache::get_or_refresh_with::<
                    FakeAsyncIoTransport,
                    _,
                >(
                    &sys_cache, dl(), sys_store_clock, sys_loader
                ))
                .unwrap();
            assert_eq!(sys_calls.load(Ordering::SeqCst), 1);
            assert_eq!(k2.ipv4[0].addr, Ipv4Addr::new(10, 1, 0, 1));
        });
    }

    fn run_real_mdns_loopback_roundtrip(
        drive: impl FnOnce(
            Arc<DnsResolverState>,
            ResolveRequest,
        ) -> Result<Vec<SocketAddr>, AioductError>,
    ) {
        // Bind an ephemeral loopback UDP responder simulating an mDNS peer.
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        responder
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let responder_addr = responder.local_addr().unwrap();
        let rogue = UdpSocket::bind("127.0.0.1:0").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_peer = Arc::clone(&stop);

        // Spawn and join the blocking loopback peer thread strictly OUTSIDE
        // every async executor.
        let peer = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let deadline = Instant::now() + Duration::from_secs(5);
            while !stop_peer.load(Ordering::Acquire) && Instant::now() < deadline {
                let (len, from) = match responder.recv_from(&mut buf) {
                    Ok(pair) => pair,
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(err) => panic!("loopback mDNS peer recv_from failed: {err}"),
                };
                //= references/rfc/rfc6762.txt#section-5.1
                //= type=test
                //# These queries are typically
                //# done using a high-numbered ephemeral UDP source port, but regardless
                //# of whether they are sent from a dynamic port or from a fixed port,
                //# these queries MUST NOT be sent using UDP source port 5353, since
                //# using UDP source port 5353 signals the presence of a fully compliant
                //# Multicast DNS querier, as described below.
                assert_ne!(
                    from.port(),
                    crate::dns::mdns::DEFAULT_MDNS_PORT,
                    "one-shot mDNS client MUST NOT use UDP source port 5353"
                );
                let req = decode_message(&buf[..len], WireMode::Multicast).unwrap();
                assert!(!req.header.rd);
                assert!(!req.header.ad);
                assert!(!req.header.cd);
                assert!(req.edns.is_none());
                assert_ne!(req.header.id, 0);

                let q = &req.questions[0];
                let canonical = Name::from_ascii("Printer.Local.").unwrap();

                // 1. Send wrong-source-port spoof from `rogue` (must be ignored).
                let wrong_port_pkt = encode_message(
                    &Message {
                        header: Header {
                            id: req.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: true,
                            tc: false,
                            rd: false,
                            ra: false,
                            z: false,
                            ad: false,
                            cd: false,
                            rcode: Rcode::NoError,
                            qdcount: 1,
                            ancount: 1,
                            nscount: 0,
                            arcount: 0,
                        },
                        questions: vec![crate::dns::wire::Question::new(
                            canonical.clone(),
                            q.qtype,
                            DnsClass::In,
                        )],
                        answers: vec![Record::new(
                            canonical.clone(),
                            DnsClass::In,
                            60,
                            Rdata::A(Ipv4Addr::new(192, 0, 2, 250)),
                        )],
                        authorities: Vec::new(),
                        additionals: Vec::new(),
                        edns: None,
                    },
                    WireMode::Multicast,
                )
                .unwrap();
                let _ = rogue.send_to(&wrong_port_pkt, from);

                // 2. Send non-zero RCODE from responder (must be silently ignored).
                let bad_rcode = encode_message(
                    &Message {
                        header: Header {
                            id: req.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: true,
                            tc: false,
                            rd: false,
                            ra: false,
                            z: false,
                            ad: false,
                            cd: false,
                            rcode: Rcode::NxDomain,
                            qdcount: 1,
                            ancount: 0,
                            nscount: 0,
                            arcount: 0,
                        },
                        questions: vec![crate::dns::wire::Question::new(
                            canonical.clone(),
                            q.qtype,
                            DnsClass::In,
                        )],
                        answers: Vec::new(),
                        authorities: Vec::new(),
                        additionals: Vec::new(),
                        edns: None,
                    },
                    WireMode::Multicast,
                )
                .unwrap();
                let _ = responder.send_to(&bad_rcode, from);

                // 3. Send genuine reply: `A` answer for A, synthesized NSEC for AAAA.
                let answers = if q.qtype == RecordType::A {
                    vec![Record::new(
                        canonical.clone(),
                        DnsClass::In,
                        120,
                        Rdata::A(Ipv4Addr::new(192, 168, 1, 88)),
                    )]
                } else {
                    vec![Record::new(
                        canonical.clone(),
                        DnsClass::In,
                        120,
                        Rdata::Nsec(NsecRecord::from_types(canonical.clone(), &[RecordType::A])),
                    )]
                };
                let good = encode_message(
                    &Message {
                        header: Header {
                            id: req.header.id,
                            qr: true,
                            opcode: Opcode::Query,
                            aa: true,
                            tc: false,
                            rd: false,
                            ra: false,
                            z: false,
                            ad: false,
                            cd: false,
                            rcode: Rcode::NoError,
                            qdcount: 1,
                            ancount: answers.len() as u16,
                            nscount: 0,
                            arcount: 0,
                        },
                        questions: vec![crate::dns::wire::Question::new(
                            canonical,
                            q.qtype,
                            DnsClass::In,
                        )],
                        answers,
                        authorities: Vec::new(),
                        additionals: Vec::new(),
                        edns: None,
                    },
                    WireMode::Multicast,
                )
                .unwrap();
                let _ = responder.send_to(&good, from);
            }
        });

        struct LoopbackPeerGuard {
            stop: Arc<AtomicBool>,
            handle: Option<std::thread::JoinHandle<()>>,
        }

        impl Drop for LoopbackPeerGuard {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::Release);
                if let Some(handle) = self.handle.take() {
                    let res = handle.join();
                    if !std::thread::panicking() {
                        res.unwrap();
                    }
                }
            }
        }

        let _peer_guard = LoopbackPeerGuard {
            stop,
            handle: Some(peer),
        };

        let config = DnsConfig::default()
            .with_lookup_order([LookupSource::Dns])
            .with_mdns(MdnsPolicy::Rfc6762)
            .with_address_selection(false);
        let mut state = DnsResolverState::from_snapshot_for_harness(
            SystemConfigSnapshot {
                config,
                hosts: HostsTable::default(),
            },
            16,
        );
        Arc::get_mut(&mut state).unwrap().machine_config =
            crate::dns::machine::lookup::LookupMachineConfig::default()
                .with_mdns_servers(vec![NameServer::mdns_at(responder_addr)]);

        let res = drive(
            state,
            ResolveRequest::new("printer.local.", 8080).with_address_family(AddressFamily::Any),
        );
        drop(_peer_guard);

        assert_eq!(
            res.unwrap(),
            vec!["192.168.1.88:8080".parse::<SocketAddr>().unwrap()]
        );
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn tokio_real_mdns_loopback_roundtrip_and_nsec_fast_settle() {
        run_real_mdns_loopback_roundtrip(|state, req| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(
                run_resolve::<crate::dns::driver::transport::TokioTransport>(state, req, None),
            )
        });
    }

    #[cfg(feature = "smol")]
    #[test]
    fn smol_real_mdns_loopback_roundtrip_and_nsec_fast_settle() {
        run_real_mdns_loopback_roundtrip(|state, req| {
            smol::block_on(run_resolve::<crate::dns::driver::transport::SmolTransport>(
                state, req, None,
            ))
        });
    }

    #[cfg(feature = "compio")]
    #[test]
    fn compio_real_mdns_loopback_roundtrip_and_nsec_fast_settle() {
        run_real_mdns_loopback_roundtrip(|state, req| {
            compio_runtime::Runtime::new()
                .unwrap()
                .block_on(
                    run_resolve::<crate::dns::driver::transport::CompioTransport>(state, req, None),
                )
        });
    }

    #[test]
    fn async_io_real_mdns_loopback_roundtrip_and_nsec_fast_settle() {
        run_real_mdns_loopback_roundtrip(|state, req| {
            smol::block_on(run_resolve::<TestAsyncIoTransport>(state, req, None))
        });
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::future::Future;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use futures_core::Stream;

    use super::{DnsTransport, FramedDnsQuery, IpFamily, drive_endpoints, run_resolve};
    use crate::AddressFamily;
    use crate::dns::DnsError;
    use crate::dns::addr_select::SourceAddressInfo;
    use crate::dns::config::{
        DnsConfig, DomainRoute, LookupSource, MdnsPolicy, NameServer, NameServerProtocol,
        SystemConfigSnapshot,
    };
    use crate::dns::mdns::{
        DEFAULT_MDNS_PORT, Ipv4Subnet, Ipv6Prefix, MAX_MDNS_CACHE_TTL_SECS, MDNS_MAX_RECV_BUF_LEN,
        MdnsInterfaceSnapshot, is_ipv6_link_local,
    };
    use crate::dns::resolver::DnsResolverState;
    use crate::dns::wire::{
        DnsClass, Header, Message, Name, NsecRecord, Opcode, Rcode, Rdata, Record, RecordType,
        SoaRecord, WireMode, decode_message, encode_message, encode_message_compressed,
    };
    use crate::endpoint_discovery::types::{EndpointQuery, EndpointSelection, ResolveRequest};

    /// Hard cap on cooperative poll iterations per fuzz run so any driver
    /// livelock fails immediately with a deterministic assertion.
    const MAX_POLL_STEPS: usize = 512;

    /// Scripted UDP/TCP server behavior for deterministic virtual-clock DNS
    /// driver fuzzing.
    #[derive(Clone, Debug)]
    pub enum FuzzDnsReplyMode {
        /// Valid `NOERROR` `A`/`AAAA` answer matching TXID, 0x20 QNAME, QTYPE,
        /// and QCLASS.
        ValidAnswer { ttl: u32, last_octet: u8 },
        /// `NOERROR` `CNAME` chain of `hops` hops ending in an answer (or loop
        /// when `loop_back` is true).
        CnameChain {
            hops: u8,
            loop_back: bool,
            last_octet: u8,
        },
        /// Valid truncated reply (`TC=1`) triggering UDP-to-TCP fallback.
        Truncated,
        /// `NXDOMAIN` response with optional SOA authority for negative caching.
        NxDomain { with_soa: bool },
        /// `SERVFAIL` response.
        ServFail,
        /// `FORMERR` response (exercises EDNS0 downgrade when OPT was sent).
        FormErr,
        /// `REFUSED` response.
        Refused,
        /// Spoofed response with mismatched TXID (exercises `ContinueUdp`).
        MismatchTxid,
        /// Spoofed response with inverted 0x20 case in question name.
        MismatchCase,
        /// Spoofed response with mismatched QTYPE.
        MismatchQtype,
        /// Oversized garbage payload (> 512 bytes) or arbitrary raw bytes.
        RawBytes(Vec<u8>),
        /// Burst of `count` spoofed UDP datagrams followed by `ValidAnswer`
        /// (when `count >= 16`, exercises `MAX_CONSECUTIVE_UDP_CYCLES`).
        SpoofBurstThenAnswer { count: u8, last_octet: u8 },
        /// Transient `EINTR` errors on UDP send/recv before answering.
        InterruptedThenAnswer { count: u8, last_octet: u8 },
        /// Short UDP send (`Ok(len.saturating_sub(1))`).
        ShortSend,
        /// Connect failure (`ConnectionRefused`).
        ConnectRefused,
        /// Drop silently until deadline expires (virtual-clock timeout).
        Timeout,
    }

    #[derive(Clone, Debug)]
    pub struct FuzzDnsServerSpec {
        pub is_tcp: bool,
        pub invalid_target: bool,
        pub udp_mode: FuzzDnsReplyMode,
        pub tcp_mode: FuzzDnsReplyMode,
    }

    /// Scripted mDNS socket behavior for deterministic virtual-clock mDNS
    /// driver fuzzing.
    #[derive(Clone, Debug)]
    pub enum FuzzMdnsReplyMode {
        /// Valid legacy-unicast `A`/`AAAA` response from an on-link port-5353
        /// peer (optional `fe80::` link-local IPv6, cache-flush bit, and case
        /// flip).
        ValidAnswer {
            ttl: u32,
            last_octet: u8,
            link_local_v6: bool,
            cache_flush: bool,
            flip_case: bool,
        },
        /// Multiple matching records in a single reply packet.
        MultiRecord { ttl: u32, count: u8 },
        /// Synthesized RFC 6762 §6.1 `NSEC` negative proof (Answer or Authority,
        /// optionally tampered with `NSEC` or `CNAME` bit).
        NsecNegative {
            in_authority: bool,
            ttl: u32,
            include_nsec_bit: bool,
            include_cname_bit: bool,
        },
        /// Contradictory positive record paired with an omitting `NSEC`.
        ContradictoryAnswerAndNsec { ttl: u32 },
        /// `CNAME` chain staying within `.local.` (or looping back).
        CnameToLocal { hops: u8, loop_back: bool },
        /// Cross-scope `CNAME` from `.local.` to unicast `target.test.`.
        CnameToUnicast { last_octet: u8 },
        /// Reply from non-5353 source port (must be silently ignored).
        SpoofedPort { wrong_port: u16 },
        /// Off-link / excluded-scope / IPv4-mapped source (must be ignored).
        OffLinkSource { variant: u8 },
        /// Burst of spoofed / off-link / wrong-port packets followed by a valid
        /// answer (exercises `MAX_CONSECUTIVE_UDP_CYCLES` yield & buffer reuse).
        SpoofBurstThenAnswer { count: u8, last_octet: u8 },
        /// Header-invalid packet (`qr=false`, `tc=true`, bad opcode, or rcode).
        BadHeader {
            qr_false: bool,
            tc: bool,
            opcode: u8,
            rcode: u8,
        },
        /// Transient recv errors (`EINTR`, `ConnectionReset`, `ConnectionRefused`)
        /// followed by a valid answer.
        TransientRecvErrThenAnswer { count: u8, last_octet: u8 },
        /// Fatal recv error (`NetworkDown`).
        FatalRecvErr,
        /// Short or failing `mdns_send_to`.
        SendErrOrShort { short: bool },
        /// Arbitrary raw wire bytes from an on-link port-5353 peer.
        RawBytes(Vec<u8>),
        /// Drop silently until deadline expires.
        Timeout,
    }

    /// Interface snapshot profile for deterministic mDNS driver fuzzing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzMdnsIfProfile {
        /// Dual-stack LAN interfaces (v4 + v6 with distinct indices).
        DualStack,
        /// IPv4-only interface snapshot.
        Ipv4Only,
        /// IPv6-only interface snapshot (including unscoped `fe80::`).
        Ipv6Only,
        /// Empty interface snapshot (unreachable).
        Empty,
        /// Multi-interface snapshot exceeding `MAX_MDNS_INTERFACES` (64) with
        /// `169.254/16` -> LAN upgrade and `if_index == 0` entries.
        MultiIfCapAndUpgrade,
        /// Overlapping subnets with ambiguous/zero `ipv6_scope_id`.
        AmbiguousOverlap,
        /// IPv6 snapshot containing only `if_index == 0` entries (exercises
        /// default-interface IPv6 fallback send and fail-closed `scope_id`).
        ZeroIfIndexV6,
    }

    impl FuzzMdnsIfProfile {
        /// Map a raw byte to a [`FuzzMdnsIfProfile`].
        pub const fn from_u8(raw: u8) -> Self {
            match raw % 7 {
                0 => Self::DualStack,
                1 => Self::Ipv4Only,
                2 => Self::Ipv6Only,
                3 => Self::Empty,
                4 => Self::MultiIfCapAndUpgrade,
                5 => Self::AmbiguousOverlap,
                _ => Self::ZeroIfIndexV6,
            }
        }
    }

    /// Parameters for one deterministic virtual-clock mDNS driver fuzz run.
    #[derive(Clone, Debug)]
    pub struct FuzzMdnsScenario {
        pub if_profile: FuzzMdnsIfProfile,
        pub v4_mode: FuzzMdnsReplyMode,
        pub v6_mode: FuzzMdnsReplyMode,
        pub unicast_mode: FuzzDnsReplyMode,
        pub host_variant: u8,
        pub family_sel: u8,
        pub port: u16,
        pub timeout_ms: u64,
        pub overall_deadline_ms: Option<u64>,
        pub enable_cache: bool,
        pub second_lookup_refresh_if: bool,
        pub fail_bind_v4: bool,
        pub fail_bind_v6: bool,
        pub fail_set_if_v4: bool,
        pub fail_set_if_v6: bool,
        pub drive_stream: bool,
        pub drop_stream_after_polls: Option<u8>,
    }

    struct SimMdnsConfig {
        interfaces: Option<MdnsInterfaceSnapshot>,
        v4_mode: FuzzMdnsReplyMode,
        v6_mode: FuzzMdnsReplyMode,
        v6_peer_scope_id: u32,
        fail_bind_v4: bool,
        fail_bind_v6: bool,
        fail_set_if_v4: bool,
        fail_set_if_v6: bool,
    }

    impl Default for SimMdnsConfig {
        fn default() -> Self {
            Self {
                interfaces: None,
                v4_mode: FuzzMdnsReplyMode::Timeout,
                v6_mode: FuzzMdnsReplyMode::Timeout,
                v6_peer_scope_id: 22,
                fail_bind_v4: false,
                fail_bind_v6: false,
                fail_set_if_v4: false,
                fail_set_if_v6: false,
            }
        }
    }

    struct SimState {
        now: Instant,
        active_udp_sockets: usize,
        active_mdns_sockets: usize,
        active_timers: usize,
        active_route_probes: usize,
        next_timer_deadline: Option<Instant>,
        servers: Vec<FuzzDnsServerSpec>,
        udp_queries_seen: usize,
        tcp_queries_seen: usize,
        mdns_queries_seen: usize,
        mdns: SimMdnsConfig,
    }

    impl SimState {
        fn new(base: Instant) -> Self {
            Self {
                now: base,
                active_udp_sockets: 0,
                active_mdns_sockets: 0,
                active_timers: 0,
                active_route_probes: 0,
                next_timer_deadline: None,
                servers: Vec::new(),
                udp_queries_seen: 0,
                tcp_queries_seen: 0,
                mdns_queries_seen: 0,
                mdns: SimMdnsConfig::default(),
            }
        }

        fn server_for(&self, addr: SocketAddr) -> Option<&FuzzDnsServerSpec> {
            let port = addr.port();
            if port >= 5300 {
                self.servers.get(usize::from(port - 5300))
            } else {
                None
            }
        }
    }

    thread_local! {
        static SIM: RefCell<Option<SimState>> = const { RefCell::new(None) };
        static BASE_INSTANT: Cell<Option<Instant>> = const { Cell::new(None) };
    }

    fn base_instant() -> Instant {
        BASE_INSTANT.with(|cell| {
            let inst = cell.get().unwrap_or_else(Instant::now);
            cell.set(Some(inst));
            inst
        })
    }

    fn with_sim<R>(f: impl FnOnce(&mut SimState) -> R) -> R {
        SIM.with(|cell| {
            let mut guard = cell.borrow_mut();
            let sim = guard.get_or_insert_with(|| SimState::new(base_instant()));
            f(sim)
        })
    }

    fn sim_now() -> Instant {
        with_sim(|sim| sim.now)
    }

    fn advance_sim_to_next_timer() -> bool {
        with_sim(|sim| {
            if let Some(target) = sim.next_timer_deadline.take()
                && target > sim.now
            {
                sim.now = target;
                return true;
            }
            if let Some(next) = sim.now.checked_add(Duration::from_millis(5)) {
                sim.now = next;
                true
            } else {
                false
            }
        })
    }

    struct SimSleep {
        deadline: Instant,
        counted: bool,
    }

    impl SimSleep {
        fn new(deadline: Instant) -> Self {
            with_sim(|sim| {
                sim.active_timers = sim.active_timers.saturating_add(1);
            });
            Self {
                deadline,
                counted: true,
            }
        }
    }

    impl Drop for SimSleep {
        fn drop(&mut self) {
            if self.counted {
                self.counted = false;
                with_sim(|sim| {
                    sim.active_timers = sim.active_timers.saturating_sub(1);
                });
            }
        }
    }

    impl Future for SimSleep {
        type Output = ();

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            with_sim(|sim| {
                if sim.now >= self.deadline {
                    Poll::Ready(())
                } else {
                    match sim.next_timer_deadline {
                        None => sim.next_timer_deadline = Some(self.deadline),
                        Some(existing) if self.deadline < existing => {
                            sim.next_timer_deadline = Some(self.deadline);
                        }
                        Some(_) => {}
                    }
                    Poll::Pending
                }
            })
        }
    }

    struct SimUdpSocket {
        server: SocketAddr,
        mode: FuzzDnsReplyMode,
        responses: VecDeque<Result<Vec<u8>, io::ErrorKind>>,
        remaining_send_eintr: u8,
        short_send: bool,
        populated: bool,
        is_mdns: bool,
        mdns_family: IpFamily,
        mdns_mode: FuzzMdnsReplyMode,
        mdns_responses: VecDeque<Result<(Vec<u8>, SocketAddr), io::ErrorKind>>,
    }

    impl SimUdpSocket {
        fn open(server: SocketAddr, mode: FuzzDnsReplyMode) -> Self {
            let remaining_send_eintr = match mode {
                FuzzDnsReplyMode::InterruptedThenAnswer { count, .. } => count.min(20),
                _ => 0,
            };
            let short_send = matches!(mode, FuzzDnsReplyMode::ShortSend);
            with_sim(|sim| {
                sim.active_udp_sockets = sim.active_udp_sockets.saturating_add(1);
            });
            Self {
                server,
                mode,
                responses: VecDeque::new(),
                remaining_send_eintr,
                short_send,
                populated: false,
                is_mdns: false,
                mdns_family: IpFamily::V4,
                mdns_mode: FuzzMdnsReplyMode::Timeout,
                mdns_responses: VecDeque::new(),
            }
        }

        fn open_mdns(family: IpFamily, mdns_mode: FuzzMdnsReplyMode) -> Self {
            with_sim(|sim| {
                sim.active_mdns_sockets = sim.active_mdns_sockets.saturating_add(1);
            });
            Self {
                server: SocketAddr::from((Ipv4Addr::UNSPECIFIED, DEFAULT_MDNS_PORT)),
                mode: FuzzDnsReplyMode::Timeout,
                responses: VecDeque::new(),
                remaining_send_eintr: 0,
                short_send: false,
                populated: false,
                is_mdns: true,
                mdns_family: family,
                mdns_mode,
                mdns_responses: VecDeque::new(),
            }
        }
    }

    impl Drop for SimUdpSocket {
        fn drop(&mut self) {
            with_sim(|sim| {
                if self.is_mdns {
                    sim.active_mdns_sockets = sim.active_mdns_sockets.saturating_sub(1);
                } else {
                    sim.active_udp_sockets = sim.active_udp_sockets.saturating_sub(1);
                }
            });
        }
    }

    struct SimUdpSocketHandle(RefCell<SimUdpSocket>);

    struct SimNoopStream;

    impl hyper::rt::Read for SimNoopStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for SimNoopStream {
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

    struct FuzzDnsTransport;

    impl DnsTransport for FuzzDnsTransport {
        type UdpSocket = SimUdpSocketHandle;
        type Sleep = SimSleep;
        type TcpStream = SimNoopStream;

        fn now() -> Instant {
            sim_now()
        }

        fn system_time() -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        }

        fn sleep_until(deadline: Instant) -> Self::Sleep {
            SimSleep::new(deadline)
        }

        async fn udp_connect(server: SocketAddr) -> io::Result<Self::UdpSocket> {
            let mode = with_sim(|sim| {
                sim.server_for(server)
                    .map(|s| s.udp_mode.clone())
                    .unwrap_or(FuzzDnsReplyMode::Timeout)
            });
            if matches!(mode, FuzzDnsReplyMode::ConnectRefused) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "fuzz connect refused",
                ));
            }
            Ok(SimUdpSocketHandle(RefCell::new(SimUdpSocket::open(
                server, mode,
            ))))
        }

        async fn udp_send(sock: &Self::UdpSocket, packet: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
            let mut st = sock.0.borrow_mut();
            if st.remaining_send_eintr > 0 {
                st.remaining_send_eintr -= 1;
                return (
                    Err(io::Error::new(io::ErrorKind::Interrupted, "fuzz eintr")),
                    packet,
                );
            }
            if st.short_send {
                st.short_send = false;
                return (Ok(packet.len().saturating_sub(1)), packet);
            }
            if !st.populated {
                st.populated = true;
                with_sim(|sim| {
                    sim.udp_queries_seen = sim.udp_queries_seen.saturating_add(1);
                });
                let server = st.server;
                let mode = st.mode.clone();
                populate_udp_responses(&mut st.responses, &packet, &mode, server);
            }
            (Ok(packet.len()), packet)
        }

        async fn udp_recv(
            sock: &Self::UdpSocket,
            mut buf: Vec<u8>,
        ) -> (io::Result<usize>, Vec<u8>) {
            let next = sock.0.borrow_mut().responses.pop_front();
            match next {
                Some(Ok(bytes)) => {
                    buf.clear();
                    buf.extend_from_slice(&bytes);
                    let len = bytes.len();
                    (Ok(len), buf)
                }
                Some(Err(kind)) => (Err(io::Error::new(kind, "fuzz udp recv err")), buf),
                None => std::future::pending().await,
            }
        }

        async fn mdns_bind(family: IpFamily) -> io::Result<Self::UdpSocket> {
            let (fail, mode) = with_sim(|sim| match family {
                IpFamily::V4 => (sim.mdns.fail_bind_v4, sim.mdns.v4_mode.clone()),
                IpFamily::V6 => (sim.mdns.fail_bind_v6, sim.mdns.v6_mode.clone()),
            });
            if fail {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "fuzz mdns bind failure",
                ));
            }
            Ok(SimUdpSocketHandle(RefCell::new(SimUdpSocket::open_mdns(
                family, mode,
            ))))
        }

        fn mdns_set_multicast_if_v4(_sock: &Self::UdpSocket, _iface: Ipv4Addr) -> io::Result<()> {
            if with_sim(|sim| sim.mdns.fail_set_if_v4) {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fuzz set_multicast_if_v4 failure",
                ))
            } else {
                Ok(())
            }
        }

        fn mdns_set_multicast_if_v6(_sock: &Self::UdpSocket, _if_index: u32) -> io::Result<()> {
            if with_sim(|sim| sim.mdns.fail_set_if_v6) {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "fuzz set_multicast_if_v6 failure",
                ))
            } else {
                Ok(())
            }
        }

        async fn mdns_send_to(
            sock: &Self::UdpSocket,
            packet: Vec<u8>,
            _target: SocketAddr,
        ) -> (io::Result<usize>, Vec<u8>) {
            let mut st = sock.0.borrow_mut();
            if let FuzzMdnsReplyMode::SendErrOrShort { short } = st.mdns_mode {
                return if short {
                    (Ok(packet.len().saturating_sub(1)), packet)
                } else {
                    (
                        Err(io::Error::new(
                            io::ErrorKind::NetworkUnreachable,
                            "fuzz mdns send err",
                        )),
                        packet,
                    )
                };
            }
            if !st.populated {
                st.populated = true;
                with_sim(|sim| {
                    sim.mdns_queries_seen = sim.mdns_queries_seen.saturating_add(1);
                });
                let (family, mode, v6_scope) = (
                    st.mdns_family,
                    st.mdns_mode.clone(),
                    with_sim(|sim| sim.mdns.v6_peer_scope_id),
                );
                populate_mdns_responses(&mut st.mdns_responses, &packet, &mode, family, v6_scope);
            }
            (Ok(packet.len()), packet)
        }

        async fn mdns_recv_from(
            sock: &Self::UdpSocket,
            mut buf: Vec<u8>,
        ) -> (io::Result<(usize, SocketAddr)>, Vec<u8>) {
            let next = sock.0.borrow_mut().mdns_responses.pop_front();
            match next {
                Some(Ok((bytes, from))) => {
                    buf.clear();
                    buf.extend_from_slice(&bytes);
                    let len = bytes.len();
                    (Ok((len, from)), buf)
                }
                Some(Err(kind)) => (Err(io::Error::new(kind, "fuzz mdns recv err")), buf),
                None => std::future::pending().await,
            }
        }

        fn mdns_interfaces_override() -> Option<MdnsInterfaceSnapshot> {
            with_sim(|sim| sim.mdns.interfaces.clone())
        }

        async fn probe_route(destination: SocketAddr) -> Option<SourceAddressInfo> {
            struct ProbeDropGuard;
            impl ProbeDropGuard {
                fn enter() -> Self {
                    with_sim(|sim| {
                        sim.active_route_probes = sim.active_route_probes.saturating_add(1);
                    });
                    Self
                }
            }
            impl Drop for ProbeDropGuard {
                fn drop(&mut self) {
                    with_sim(|sim| {
                        sim.active_route_probes = sim.active_route_probes.saturating_sub(1);
                    });
                }
            }
            let _guard = ProbeDropGuard::enter();
            let selector = match destination.ip() {
                IpAddr::V4(v4) => v4.octets()[3],
                IpAddr::V6(v6) => v6.octets()[15],
            };
            if selector % 5 == 0 {
                SimSleep::new(sim_now() + Duration::from_millis(5)).await;
            }
            if selector % 3 == 0 {
                return None;
            }
            Some(SourceAddressInfo::from_ip(destination.ip()))
        }

        async fn tcp_exchange(
            server: SocketAddr,
            query: FramedDnsQuery,
        ) -> Result<Vec<u8>, DnsError> {
            let mode = with_sim(|sim| {
                sim.tcp_queries_seen = sim.tcp_queries_seen.saturating_add(1);
                sim.server_for(server)
                    .map(|s| s.tcp_mode.clone())
                    .unwrap_or(FuzzDnsReplyMode::Timeout)
            });
            let wire_query = query.as_bytes().get(2..).unwrap_or(&[]);
            match mode {
                FuzzDnsReplyMode::ConnectRefused => Err(DnsError::Connect {
                    kind: io::ErrorKind::ConnectionRefused,
                    os_code: None,
                    message: "fuzz tcp refused".to_owned(),
                }),
                FuzzDnsReplyMode::Timeout => std::future::pending().await,
                FuzzDnsReplyMode::RawBytes(raw) => Ok(raw),
                other => build_reply_packet(wire_query, &other).ok_or(DnsError::UnexpectedEof),
            }
        }

        async fn tcp_connect(_server: SocketAddr) -> io::Result<Self::TcpStream> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "fuzz"))
        }
    }

    fn populate_udp_responses(
        out: &mut VecDeque<Result<Vec<u8>, io::ErrorKind>>,
        query_wire: &[u8],
        mode: &FuzzDnsReplyMode,
        _server: SocketAddr,
    ) {
        match mode {
            FuzzDnsReplyMode::Timeout
            | FuzzDnsReplyMode::ConnectRefused
            | FuzzDnsReplyMode::ShortSend => {}
            FuzzDnsReplyMode::SpoofBurstThenAnswer { count, last_octet } => {
                let burst = usize::from((*count).min(24));
                for i in 0..burst {
                    if i % 3 == 0 {
                        if let Some(bad) =
                            build_reply_packet(query_wire, &FuzzDnsReplyMode::MismatchTxid)
                        {
                            out.push_back(Ok(bad));
                        }
                    } else if i % 3 == 1 {
                        out.push_back(Ok(vec![0xaa; 600]));
                    } else if let Some(bad) =
                        build_reply_packet(query_wire, &FuzzDnsReplyMode::MismatchCase)
                    {
                        out.push_back(Ok(bad));
                    }
                }
                if let Some(good) = build_reply_packet(
                    query_wire,
                    &FuzzDnsReplyMode::ValidAnswer {
                        ttl: 60,
                        last_octet: *last_octet,
                    },
                ) {
                    out.push_back(Ok(good));
                }
            }
            FuzzDnsReplyMode::InterruptedThenAnswer { count, last_octet } => {
                for _ in 0..(*count).min(18) {
                    out.push_back(Err(io::ErrorKind::Interrupted));
                }
                if let Some(good) = build_reply_packet(
                    query_wire,
                    &FuzzDnsReplyMode::ValidAnswer {
                        ttl: 60,
                        last_octet: *last_octet,
                    },
                ) {
                    out.push_back(Ok(good));
                }
            }
            FuzzDnsReplyMode::MismatchTxid
            | FuzzDnsReplyMode::MismatchCase
            | FuzzDnsReplyMode::MismatchQtype
            | FuzzDnsReplyMode::RawBytes(_) => {
                if let Some(pkt) = build_reply_packet(query_wire, mode) {
                    out.push_back(Ok(pkt));
                }
                // After ignoring spoofed packet, no further packets arrive;
                // virtual clock will trigger deadline timeout deterministically.
            }
            other => {
                if let Some(pkt) = build_reply_packet(query_wire, other) {
                    out.push_back(Ok(pkt));
                }
            }
        }
    }

    fn base_response_header(req: &Header, rcode: Rcode, tc: bool) -> Header {
        Header {
            id: req.id,
            qr: true,
            opcode: req.opcode,
            aa: false,
            tc,
            rd: req.rd,
            ra: true,
            z: false,
            ad: false,
            cd: false,
            rcode,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    fn flip_first_ascii_letter_case(name: &Name) -> Option<Name> {
        let mut s = name.to_string();
        let bytes = s.as_bytes().to_vec();
        let mut out = bytes;
        let mut flipped = false;
        for b in &mut out {
            if b.is_ascii_alphabetic() {
                *b ^= 0x20;
                flipped = true;
                break;
            }
        }
        if !flipped {
            return None;
        }
        s = String::from_utf8(out).ok()?;
        Name::from_ascii(&s).ok()
    }

    fn answer_rdata(qtype: RecordType, last_octet: u8) -> Rdata {
        let host = last_octet.max(1);
        match qtype {
            RecordType::Aaaa => Rdata::Aaaa(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0,
                0,
                0,
                0,
                0,
                u16::from(host),
            )),
            _ => Rdata::A(Ipv4Addr::new(192, 0, 2, host)),
        }
    }

    fn build_reply_packet(query_wire: &[u8], mode: &FuzzDnsReplyMode) -> Option<Vec<u8>> {
        if let FuzzDnsReplyMode::RawBytes(raw) = mode {
            return Some(raw[..raw.len().min(4096)].to_vec());
        }
        let req = decode_message(query_wire, WireMode::Unicast).ok()?;
        let q = req.questions.first()?.clone();
        let mut msg = Message {
            header: base_response_header(&req.header, Rcode::NoError, false),
            questions: vec![q.clone()],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        };

        match mode {
            FuzzDnsReplyMode::ValidAnswer { ttl, last_octet } => {
                let ttl = (*ttl).clamp(1, 3600);
                msg.answers.push(Record::new(
                    q.qname.clone(),
                    DnsClass::In,
                    ttl,
                    answer_rdata(q.qtype, *last_octet),
                ));
                // Emit multiple distinct addresses on even octets (and > 16 on
                // multiples of 16 to exercise cooperative route-probe yielding).
                if last_octet.is_multiple_of(16) {
                    let base = (*last_octet).max(1);
                    for delta in 1..=17u8 {
                        let extra = base.wrapping_add(delta).max(1);
                        if extra != base {
                            msg.answers.push(Record::new(
                                q.qname.clone(),
                                DnsClass::In,
                                ttl,
                                answer_rdata(q.qtype, extra),
                            ));
                        }
                    }
                } else if last_octet.is_multiple_of(2) {
                    let first = (*last_octet).max(1);
                    let second = first.wrapping_add(1).max(1);
                    if second != first {
                        msg.answers.push(Record::new(
                            q.qname,
                            DnsClass::In,
                            ttl,
                            answer_rdata(q.qtype, second),
                        ));
                    }
                }
            }
            FuzzDnsReplyMode::CnameChain {
                hops,
                loop_back,
                last_octet,
            } => {
                let n = usize::from((*hops).clamp(1, 10));
                let mut cur = q.qname.clone();
                for idx in 0..n {
                    let target_str = if *loop_back && idx + 1 == n {
                        q.qname.to_string()
                    } else {
                        format!("hop{idx}.example.test.")
                    };
                    let target = Name::from_ascii(&target_str).ok()?;
                    msg.answers.push(Record::new(
                        cur.clone(),
                        DnsClass::In,
                        60,
                        Rdata::Cname(target.clone()),
                    ));
                    cur = target;
                }
                if !*loop_back {
                    msg.answers.push(Record::new(
                        cur,
                        DnsClass::In,
                        60,
                        answer_rdata(q.qtype, *last_octet),
                    ));
                }
            }
            FuzzDnsReplyMode::Truncated => {
                msg.header.tc = true;
            }
            FuzzDnsReplyMode::NxDomain { with_soa } => {
                msg.header.rcode = Rcode::NxDomain;
                if *with_soa {
                    let zone = Name::from_ascii("test.").ok()?;
                    let mname = Name::from_ascii("ns1.test.").ok()?;
                    let rname = Name::from_ascii("admin.test.").ok()?;
                    msg.authorities.push(Record::new(
                        zone,
                        DnsClass::In,
                        300,
                        Rdata::Soa(SoaRecord {
                            mname,
                            rname,
                            serial: 1,
                            refresh: 60,
                            retry: 60,
                            expire: 600,
                            minimum: 120,
                        }),
                    ));
                }
            }
            FuzzDnsReplyMode::ServFail => {
                msg.header.rcode = Rcode::ServFail;
            }
            FuzzDnsReplyMode::FormErr => {
                msg.header.rcode = Rcode::FormErr;
            }
            FuzzDnsReplyMode::Refused => {
                msg.header.rcode = Rcode::Refused;
            }
            FuzzDnsReplyMode::MismatchTxid => {
                msg.header.id = req.header.id.wrapping_add(1);
            }
            FuzzDnsReplyMode::MismatchCase => {
                if let Some(flipped) = flip_first_ascii_letter_case(&q.qname) {
                    msg.questions[0].qname = flipped;
                } else {
                    msg.header.id = req.header.id.wrapping_add(2);
                }
            }
            FuzzDnsReplyMode::MismatchQtype => {
                msg.questions[0].qtype = if q.qtype == RecordType::A {
                    RecordType::Aaaa
                } else {
                    RecordType::A
                };
            }
            _ => return None,
        }

        msg.header.ancount = msg.answers.len() as u16;
        msg.header.nscount = msg.authorities.len() as u16;
        encode_message(&msg, WireMode::Unicast).ok()
    }

    fn build_resolver_state(
        servers: &[FuzzDnsServerSpec],
        timeout_ms: u64,
        attempts: u8,
        enable_cache: bool,
    ) -> Arc<DnsResolverState> {
        let mut ns_list = Vec::new();
        for (idx, spec) in servers.iter().take(4).enumerate() {
            let addr: SocketAddr = if spec.invalid_target {
                if idx % 2 == 0 {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 53))
                } else {
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
                }
            } else {
                SocketAddr::from((
                    Ipv4Addr::new(198, 51, 100, 1 + idx as u8),
                    5300 + idx as u16,
                ))
            };
            let proto = if spec.is_tcp {
                NameServerProtocol::Tcp
            } else {
                NameServerProtocol::Udp
            };
            ns_list.push(NameServer::new(addr, proto));
        }
        let max_entries = if enable_cache { 16 } else { 0 };
        let config = DnsConfig::from_name_servers(ns_list)
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_millis(timeout_ms.clamp(10, 5_000)))
            .with_attempts(attempts.clamp(1, 3))
            .with_cache_max_entries(max_entries);
        let snapshot = SystemConfigSnapshot {
            config,
            hosts: Default::default(),
        };
        DnsResolverState::from_snapshot_for_harness(snapshot, max_entries)
    }

    fn verify_addr_consistency(addrs: &[SocketAddr], port: u16, family: AddressFamily) {
        for addr in addrs {
            assert_eq!(
                addr.port(),
                port,
                "resolved address port must match requested port"
            );
            match family {
                AddressFamily::Ipv4Only => {
                    assert!(addr.is_ipv4(), "Ipv4Only lookup returned IPv6 {addr}");
                }
                AddressFamily::Ipv6Only => {
                    assert!(addr.is_ipv6(), "Ipv6Only lookup returned IPv4 {addr}");
                }
                AddressFamily::Any | AddressFamily::PreferIpv4 | AddressFamily::PreferIpv6 => {}
            }
        }
    }

    /// Parameters for one deterministic virtual-clock DNS engine fuzz run.
    #[derive(Clone, Debug)]
    pub struct FuzzEngineScenario {
        pub servers: Vec<FuzzDnsServerSpec>,
        pub family_sel: u8,
        pub port: u16,
        pub timeout_ms: u64,
        pub overall_deadline_ms: Option<u64>,
        pub attempts: u8,
        pub enable_cache: bool,
        pub drive_stream: bool,
        pub drop_stream_after_polls: Option<u8>,
    }

    /// Drive both `run_resolve::<FuzzDnsTransport>` and
    /// `drive_endpoints::<FuzzDnsTransport>` on a deterministic virtual-clock
    /// in-memory transport (zero OS sockets, zero wall-clock sleeps).
    pub fn run_engine_scenario(scenario: &FuzzEngineScenario) {
        let servers = &scenario.servers;
        if servers.is_empty() {
            return;
        }
        let family = match scenario.family_sel % 5 {
            0 => AddressFamily::Ipv4Only,
            1 => AddressFamily::Ipv6Only,
            2 => AddressFamily::PreferIpv4,
            3 => AddressFamily::PreferIpv6,
            _ => AddressFamily::Any,
        };
        let port = if scenario.port == 0 {
            443
        } else {
            scenario.port
        };
        let base = base_instant();
        with_sim(|sim| {
            *sim = SimState::new(base);
            sim.servers = servers.iter().take(4).cloned().collect();
        });

        let state = build_resolver_state(
            servers,
            scenario.timeout_ms,
            scenario.attempts,
            scenario.enable_cache,
        );
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let timeout = scenario
            .overall_deadline_ms
            .map(|ms| Duration::from_millis(ms.clamp(0, 10_000)));

        if !scenario.drive_stream {
            let req = ResolveRequest::new("fuzz-target.test.", port)
                .with_address_family(family)
                .with_timeout(timeout);
            let mut fut = Box::pin(run_resolve::<FuzzDnsTransport>(state, req, None));
            let mut outcome = None;
            for _ in 0..MAX_POLL_STEPS {
                match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(res) => {
                        outcome = Some(res);
                        break;
                    }
                    Poll::Pending => {
                        let _ = advance_sim_to_next_timer();
                    }
                }
            }
            drop(fut);
            let res = outcome;
            assert!(
                res.is_some(),
                "run_resolve failed to terminate within {MAX_POLL_STEPS} polls"
            );
            if let Some(Ok(addrs)) = res {
                assert!(
                    !addrs.is_empty(),
                    "run_resolve returned Ok with an empty address list"
                );
                verify_addr_consistency(&addrs, port, family);
            }
        } else {
            let query = EndpointQuery {
                host: "fuzz-stream.test.".to_owned(),
                port,
                address_family: family,
                selection: EndpointSelection::Initial,
                timeout,
            };
            let mut stream = drive_endpoints::<FuzzDnsTransport>(state, query);
            let mut finished = false;
            let drop_at = scenario
                .drop_stream_after_polls
                .map(|n| usize::from(n % 12));
            for step in 0..MAX_POLL_STEPS {
                if drop_at == Some(step) {
                    break;
                }
                match Pin::new(&mut stream).poll_next(&mut cx) {
                    Poll::Ready(Some(Ok(answer))) => {
                        if let crate::endpoint_discovery::types::EndpointOutcome::Addresses(addrs) =
                            &answer.outcome
                        {
                            verify_addr_consistency(addrs, port, family);
                        }
                    }
                    Poll::Ready(Some(Err(_err))) => {}
                    Poll::Ready(None) => {
                        finished = true;
                        break;
                    }
                    Poll::Pending => {
                        let _ = advance_sim_to_next_timer();
                    }
                }
            }
            if finished {
                assert!(
                    Pin::new(&mut stream).poll_next(&mut cx).is_ready(),
                    "completed endpoint stream returned Pending after None"
                );
            } else {
                assert!(
                    drop_at.is_some(),
                    "drive_endpoints failed to terminate within {MAX_POLL_STEPS} polls"
                );
            }
            drop(stream);
        }

        let (leaked_sockets, leaked_mdns, leaked_timers, leaked_probes) = with_sim(|sim| {
            (
                sim.active_udp_sockets,
                sim.active_mdns_sockets,
                sim.active_timers,
                sim.active_route_probes,
            )
        });
        assert_eq!(
            leaked_sockets, 0,
            "engine leaked {leaked_sockets} UDP socket(s) after teardown"
        );
        assert_eq!(
            leaked_mdns, 0,
            "engine leaked {leaked_mdns} mDNS socket(s) after teardown"
        );
        assert_eq!(
            leaked_timers, 0,
            "engine leaked {leaked_timers} sleep timer(s) after teardown"
        );
        assert_eq!(
            leaked_probes, 0,
            "engine leaked {leaked_probes} route probe(s) after teardown"
        );
    }

    fn build_mdns_if_snapshot(profile: FuzzMdnsIfProfile) -> MdnsInterfaceSnapshot {
        match profile {
            FuzzMdnsIfProfile::DualStack => MdnsInterfaceSnapshot {
                ipv4: vec![Ipv4Subnet {
                    addr: Ipv4Addr::new(192, 168, 1, 10),
                    prefix_len: 24,
                    if_index: 2,
                    ipv6_scope_id: 22,
                }],
                ipv6: vec![Ipv6Prefix {
                    addr: Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0, 0, 0, 0, 1),
                    prefix_len: 64,
                    if_index: 22,
                }],
            },
            FuzzMdnsIfProfile::Ipv4Only => MdnsInterfaceSnapshot {
                ipv4: vec![Ipv4Subnet {
                    addr: Ipv4Addr::new(192, 168, 1, 10),
                    prefix_len: 24,
                    if_index: 2,
                    ipv6_scope_id: 0,
                }],
                ipv6: Vec::new(),
            },
            FuzzMdnsIfProfile::Ipv6Only => MdnsInterfaceSnapshot {
                ipv4: Vec::new(),
                ipv6: vec![Ipv6Prefix {
                    addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                    prefix_len: 64,
                    if_index: 22,
                }],
            },
            FuzzMdnsIfProfile::Empty => MdnsInterfaceSnapshot::default(),
            FuzzMdnsIfProfile::MultiIfCapAndUpgrade => {
                let mut ipv4 = vec![
                    Ipv4Subnet {
                        addr: Ipv4Addr::new(169, 254, 1, 10),
                        prefix_len: 16,
                        if_index: 2,
                        ipv6_scope_id: 22,
                    },
                    Ipv4Subnet {
                        addr: Ipv4Addr::new(192, 168, 1, 10),
                        prefix_len: 24,
                        if_index: 2,
                        ipv6_scope_id: 22,
                    },
                ];
                let mut ipv6 = Vec::new();
                for i in 0..70u32 {
                    ipv4.push(Ipv4Subnet {
                        addr: Ipv4Addr::new(10, 0, (i / 255) as u8, (i % 254 + 1) as u8),
                        prefix_len: 24,
                        if_index: i + 10,
                        ipv6_scope_id: i + 100,
                    });
                    ipv6.push(Ipv6Prefix {
                        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, (i as u16) + 1),
                        prefix_len: 64,
                        if_index: i + 100,
                    });
                }
                MdnsInterfaceSnapshot { ipv4, ipv6 }
            }
            FuzzMdnsIfProfile::AmbiguousOverlap => MdnsInterfaceSnapshot {
                ipv4: vec![
                    Ipv4Subnet {
                        addr: Ipv4Addr::new(192, 168, 1, 10),
                        prefix_len: 24,
                        if_index: 2,
                        ipv6_scope_id: 22,
                    },
                    Ipv4Subnet {
                        addr: Ipv4Addr::new(192, 168, 1, 20),
                        prefix_len: 24,
                        if_index: 3,
                        ipv6_scope_id: 33,
                    },
                ],
                ipv6: vec![
                    Ipv6Prefix {
                        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                        prefix_len: 64,
                        if_index: 22,
                    },
                    Ipv6Prefix {
                        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                        prefix_len: 128,
                        if_index: 33,
                    },
                ],
            },
            FuzzMdnsIfProfile::ZeroIfIndexV6 => MdnsInterfaceSnapshot {
                ipv4: Vec::new(),
                ipv6: vec![Ipv6Prefix {
                    addr: Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0, 0, 0, 0, 1),
                    prefix_len: 64,
                    if_index: 0,
                }],
            },
        }
    }

    fn mdns_peer_for(family: IpFamily, port: u16, v6_scope_id: u32) -> SocketAddr {
        match family {
            IpFamily::V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), port),
            IpFamily::V6 => SocketAddr::V6(std::net::SocketAddrV6::new(
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x50),
                port,
                0,
                v6_scope_id,
            )),
        }
    }

    fn build_mdns_reply(
        query_wire: &[u8],
        mode: &FuzzMdnsReplyMode,
        family: IpFamily,
        v6_scope_id: u32,
    ) -> Option<(Vec<u8>, SocketAddr)> {
        let on_link = mdns_peer_for(family, DEFAULT_MDNS_PORT, v6_scope_id);
        if let FuzzMdnsReplyMode::RawBytes(raw) = mode {
            return Some((
                raw[..raw.len().min(MDNS_MAX_RECV_BUF_LEN)].to_vec(),
                on_link,
            ));
        }
        let req = decode_message(query_wire, WireMode::Multicast).ok()?;
        let mut q = req.questions.first()?.clone();
        let mut header = Header {
            id: req.header.id,
            qr: true,
            opcode: Opcode::Query,
            aa: true,
            tc: false,
            rd: false,
            ra: false,
            z: false,
            ad: false,
            cd: false,
            rcode: Rcode::NoError,
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        };
        let mut answers = Vec::new();
        let mut authorities = Vec::new();
        let mut from = on_link;

        match mode {
            FuzzMdnsReplyMode::ValidAnswer {
                ttl,
                last_octet,
                link_local_v6,
                cache_flush,
                flip_case,
            } => {
                if *flip_case {
                    q.qname = q.qname.apply_0x20_bits(&[0xFF]);
                }
                let rdata = match q.qtype {
                    RecordType::Aaaa if *link_local_v6 => Rdata::Aaaa(Ipv6Addr::new(
                        0xfe80,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        u16::from((*last_octet).max(1)),
                    )),
                    RecordType::Aaaa => Rdata::Aaaa(Ipv6Addr::new(
                        0x2001,
                        0x0db8,
                        0xabcd,
                        0,
                        0,
                        0,
                        0,
                        u16::from((*last_octet).max(1)),
                    )),
                    _ => Rdata::A(Ipv4Addr::new(192, 168, 1, (*last_octet).max(1))),
                };
                answers.push(
                    Record::new(q.qname.clone(), DnsClass::In, *ttl, rdata)
                        .with_cache_flush(*cache_flush),
                );
            }
            FuzzMdnsReplyMode::MultiRecord { ttl, count } => {
                let n = (*count).clamp(1, 8);
                for idx in 1..=n {
                    let rdata = match q.qtype {
                        RecordType::Aaaa => Rdata::Aaaa(Ipv6Addr::new(
                            0xfe80,
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            u16::from(idx) + 10,
                        )),
                        _ => Rdata::A(Ipv4Addr::new(192, 168, 1, idx + 10)),
                    };
                    answers.push(Record::new(q.qname.clone(), DnsClass::In, *ttl, rdata));
                }
            }
            FuzzMdnsReplyMode::NsecNegative {
                in_authority,
                ttl,
                include_nsec_bit,
                include_cname_bit,
            } => {
                let mut types = vec![if q.qtype == RecordType::A {
                    RecordType::Aaaa
                } else {
                    RecordType::A
                }];
                if *include_nsec_bit {
                    types.push(RecordType::Nsec);
                }
                if *include_cname_bit {
                    types.push(RecordType::Cname);
                }
                let rr = Record::new(
                    q.qname.clone(),
                    DnsClass::In,
                    *ttl,
                    Rdata::Nsec(NsecRecord::from_types(q.qname.clone(), &types)),
                );
                if *in_authority {
                    authorities.push(rr);
                } else {
                    answers.push(rr);
                }
            }
            FuzzMdnsReplyMode::ContradictoryAnswerAndNsec { ttl } => {
                let (ans_rdata, other_type) = match q.qtype {
                    RecordType::Aaaa => (
                        Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 77)),
                        RecordType::A,
                    ),
                    _ => (Rdata::A(Ipv4Addr::new(192, 168, 1, 77)), RecordType::Aaaa),
                };
                answers.push(Record::new(q.qname.clone(), DnsClass::In, *ttl, ans_rdata));
                answers.push(Record::new(
                    q.qname.clone(),
                    DnsClass::In,
                    (*ttl).max(1),
                    Rdata::Nsec(NsecRecord::from_types(q.qname.clone(), &[other_type])),
                ));
            }
            FuzzMdnsReplyMode::CnameToLocal { hops, loop_back } => {
                let n = usize::from((*hops).clamp(1, 5));
                let mut cur = q.qname.clone();
                for idx in 0..n {
                    let target_s = if *loop_back && idx + 1 == n {
                        q.qname.to_fqdn()
                    } else {
                        format!("hop{idx}.local.")
                    };
                    let target = Name::from_ascii(&target_s).ok()?;
                    answers.push(Record::new(
                        cur,
                        DnsClass::In,
                        10,
                        Rdata::Cname(target.clone()),
                    ));
                    cur = target;
                }
                if !*loop_back {
                    answers.push(Record::new(
                        cur,
                        DnsClass::In,
                        10,
                        match q.qtype {
                            RecordType::Aaaa => {
                                Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 88))
                            }
                            _ => Rdata::A(Ipv4Addr::new(192, 168, 1, 88)),
                        },
                    ));
                }
            }
            FuzzMdnsReplyMode::CnameToUnicast { last_octet } => {
                let target = Name::from_ascii("unicast.test.").ok()?;
                answers.push(Record::new(
                    q.qname.clone(),
                    DnsClass::In,
                    10,
                    Rdata::Cname(target),
                ));
                let _ = last_octet;
            }
            FuzzMdnsReplyMode::SpoofedPort { wrong_port } => {
                let port = if *wrong_port == DEFAULT_MDNS_PORT {
                    5354
                } else {
                    *wrong_port
                };
                from = mdns_peer_for(family, port, v6_scope_id);
                answers.push(Record::new(
                    q.qname.clone(),
                    DnsClass::In,
                    10,
                    Rdata::A(Ipv4Addr::new(192, 168, 1, 91)),
                ));
            }
            FuzzMdnsReplyMode::OffLinkSource { variant } => {
                from = match variant % 4 {
                    0 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), DEFAULT_MDNS_PORT),
                    1 => SocketAddr::V6(std::net::SocketAddrV6::new(
                        Ipv6Addr::new(0x2001, 0x0db8, 0xbeef, 0, 0, 0, 0, 1),
                        DEFAULT_MDNS_PORT,
                        0,
                        0,
                    )),
                    2 => SocketAddr::new(
                        IpAddr::V6(Ipv4Addr::new(192, 168, 1, 99).to_ipv6_mapped()),
                        DEFAULT_MDNS_PORT,
                    ),
                    _ => SocketAddr::V6(std::net::SocketAddrV6::new(
                        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xdead),
                        DEFAULT_MDNS_PORT,
                        0,
                        12, // excluded VPN scope_id
                    )),
                };
                answers.push(Record::new(
                    q.qname.clone(),
                    DnsClass::In,
                    10,
                    Rdata::A(Ipv4Addr::new(192, 168, 1, 92)),
                ));
            }
            FuzzMdnsReplyMode::BadHeader {
                qr_false,
                tc,
                opcode,
                rcode,
            } => {
                header.qr = !*qr_false;
                header.tc = *tc;
                header.opcode = match opcode % 3 {
                    0 => Opcode::Query,
                    1 => Opcode::IQuery,
                    _ => Opcode::Status,
                };
                header.rcode = match rcode % 4 {
                    0 => Rcode::NoError,
                    1 => Rcode::NxDomain,
                    2 => Rcode::ServFail,
                    _ => Rcode::Refused,
                };
            }
            _ => return None,
        }

        header.ancount = answers.len() as u16;
        header.nscount = authorities.len() as u16;
        let msg = Message {
            header,
            questions: vec![q],
            answers,
            authorities,
            additionals: Vec::new(),
            edns: None,
        };
        Some((
            encode_message_compressed(&msg, WireMode::Multicast).ok()?,
            from,
        ))
    }

    fn populate_mdns_responses(
        out: &mut VecDeque<Result<(Vec<u8>, SocketAddr), io::ErrorKind>>,
        query_wire: &[u8],
        mode: &FuzzMdnsReplyMode,
        family: IpFamily,
        v6_scope_id: u32,
    ) {
        match mode {
            FuzzMdnsReplyMode::Timeout | FuzzMdnsReplyMode::SendErrOrShort { .. } => {}
            FuzzMdnsReplyMode::FatalRecvErr => {
                out.push_back(Err(io::ErrorKind::NetworkDown));
            }
            FuzzMdnsReplyMode::SpoofBurstThenAnswer { count, last_octet } => {
                let burst = usize::from((*count).min(24));
                for i in 0..burst {
                    if i % 3 == 0 {
                        if let Some(bad) = build_mdns_reply(
                            query_wire,
                            &FuzzMdnsReplyMode::OffLinkSource { variant: i as u8 },
                            family,
                            v6_scope_id,
                        ) {
                            out.push_back(Ok(bad));
                        }
                    } else if i % 3 == 1 {
                        if let Some(bad) = build_mdns_reply(
                            query_wire,
                            &FuzzMdnsReplyMode::SpoofedPort { wrong_port: 5354 },
                            family,
                            v6_scope_id,
                        ) {
                            out.push_back(Ok(bad));
                        }
                    } else if let Some(bad) = build_mdns_reply(
                        query_wire,
                        &FuzzMdnsReplyMode::BadHeader {
                            qr_false: false,
                            tc: true,
                            opcode: 0,
                            rcode: 0,
                        },
                        family,
                        v6_scope_id,
                    ) {
                        out.push_back(Ok(bad));
                    }
                }
                if let Some(good) = build_mdns_reply(
                    query_wire,
                    &FuzzMdnsReplyMode::ValidAnswer {
                        ttl: 120,
                        last_octet: *last_octet,
                        link_local_v6: family == IpFamily::V6,
                        cache_flush: true,
                        flip_case: true,
                    },
                    family,
                    v6_scope_id,
                ) {
                    out.push_back(Ok(good));
                }
            }
            FuzzMdnsReplyMode::TransientRecvErrThenAnswer { count, last_octet } => {
                for i in 0..(*count).min(18) {
                    let kind = match i % 3 {
                        0 => io::ErrorKind::Interrupted,
                        1 => io::ErrorKind::ConnectionReset,
                        _ => io::ErrorKind::ConnectionRefused,
                    };
                    out.push_back(Err(kind));
                }
                if let Some(good) = build_mdns_reply(
                    query_wire,
                    &FuzzMdnsReplyMode::ValidAnswer {
                        ttl: 10,
                        last_octet: *last_octet,
                        link_local_v6: family == IpFamily::V6,
                        cache_flush: false,
                        flip_case: false,
                    },
                    family,
                    v6_scope_id,
                ) {
                    out.push_back(Ok(good));
                }
            }
            other => {
                if let Some(pair) = build_mdns_reply(query_wire, other, family, v6_scope_id) {
                    out.push_back(Ok(pair));
                }
            }
        }
    }

    /// Drive `run_resolve::<FuzzDnsTransport>` and
    /// `drive_endpoints::<FuzzDnsTransport>` over mDNS paths (`MdnsPolicy::Rfc6762`)
    /// with zero OS sockets, zero threads, and zero wall-clock sleeps.
    pub fn run_mdns_engine_scenario(scenario: &FuzzMdnsScenario) {
        let family = match scenario.family_sel % 5 {
            0 => AddressFamily::Ipv4Only,
            1 => AddressFamily::Ipv6Only,
            2 => AddressFamily::PreferIpv4,
            3 => AddressFamily::PreferIpv6,
            _ => AddressFamily::Any,
        };
        let port = if scenario.port == 0 {
            443
        } else {
            scenario.port
        };
        let (host, with_split_route) = match scenario.host_variant % 6 {
            0 => ("printer.local.", false),
            1 => ("PRINTER.LOCAL", false),
            2 => ("10.1.254.169.in-addr.arpa.", false),
            3 => ("1.0.0.0.b.e.f.ip6.arpa.", false),
            4 => ("local.", false),
            _ => ("api.svc.cluster.local.", true),
        };
        let base = base_instant();
        let snapshot_if = build_mdns_if_snapshot(scenario.if_profile);
        let v6_peer_scope_id = match scenario.if_profile {
            FuzzMdnsIfProfile::AmbiguousOverlap | FuzzMdnsIfProfile::ZeroIfIndexV6 => 0,
            _ => 22,
        };
        with_sim(|sim| {
            *sim = SimState::new(base);
            sim.servers = vec![FuzzDnsServerSpec {
                is_tcp: false,
                invalid_target: false,
                udp_mode: scenario.unicast_mode.clone(),
                tcp_mode: FuzzDnsReplyMode::Timeout,
            }];
            sim.mdns = SimMdnsConfig {
                interfaces: Some(snapshot_if),
                v4_mode: scenario.v4_mode.clone(),
                v6_mode: scenario.v6_mode.clone(),
                v6_peer_scope_id,
                fail_bind_v4: scenario.fail_bind_v4,
                fail_bind_v6: scenario.fail_bind_v6,
                fail_set_if_v4: scenario.fail_set_if_v4,
                fail_set_if_v6: scenario.fail_set_if_v6,
            };
        });

        let unicast_ns = NameServer::new(
            SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 5300)),
            NameServerProtocol::Udp,
        );
        let max_entries = if scenario.enable_cache { 16 } else { 0 };
        let mut config = DnsConfig::from_name_servers(vec![unicast_ns.clone()])
            .with_mdns(MdnsPolicy::Rfc6762)
            .with_lookup_order([LookupSource::Dns])
            .with_timeout(Duration::from_millis(scenario.timeout_ms.clamp(10, 1_000)))
            .with_attempts(2)
            .with_cache_max_entries(max_entries);
        if with_split_route
            && let Ok(route) = DomainRoute::new("svc.cluster.local.", vec![unicast_ns])
        {
            config = config.with_domain_route(route);
        }
        let state = DnsResolverState::from_snapshot_for_harness(
            SystemConfigSnapshot {
                config,
                hosts: Default::default(),
            },
            max_entries,
        );
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let timeout = scenario
            .overall_deadline_ms
            .map(|ms| Duration::from_millis(ms.clamp(0, 3_000)));

        let rounds = if scenario.second_lookup_refresh_if {
            2
        } else {
            1
        };
        for round in 0..rounds {
            if round == 1 {
                // Simulate interface snapshot refresh + advancing past 10s clamp.
                with_sim(|sim| {
                    sim.mdns.interfaces =
                        Some(build_mdns_if_snapshot(FuzzMdnsIfProfile::DualStack));
                    sim.mdns.v6_peer_scope_id = 22;
                    if let Some(next) = sim
                        .now
                        .checked_add(Duration::from_secs(u64::from(MAX_MDNS_CACHE_TTL_SECS) + 1))
                    {
                        sim.now = next;
                    }
                });
            }
            let round_timeout = if round == 1 {
                timeout.map(|_| Duration::from_millis(1_500))
            } else {
                timeout
            };

            if !scenario.drive_stream {
                let req = ResolveRequest::new(host, port)
                    .with_address_family(family)
                    .with_timeout(round_timeout);
                let mut fut = Box::pin(run_resolve::<FuzzDnsTransport>(
                    Arc::clone(&state),
                    req,
                    None,
                ));
                let mut outcome = None;
                for _ in 0..MAX_POLL_STEPS {
                    match fut.as_mut().poll(&mut cx) {
                        Poll::Ready(res) => {
                            outcome = Some(res);
                            break;
                        }
                        Poll::Pending => {
                            let _ = advance_sim_to_next_timer();
                        }
                    }
                }
                drop(fut);
                let res = outcome;
                assert!(
                    res.is_some(),
                    "mDNS run_resolve failed to terminate within {MAX_POLL_STEPS} polls"
                );
                if let Some(Ok(addrs)) = res {
                    assert!(!addrs.is_empty(), "mDNS run_resolve returned empty Ok");
                    verify_addr_consistency(&addrs, port, family);
                    if scenario.if_profile == FuzzMdnsIfProfile::AmbiguousOverlap && round == 0 {
                        for addr in &addrs {
                            if let SocketAddr::V6(v6) = addr
                                && is_ipv6_link_local(*v6.ip())
                            {
                                assert_eq!(
                                    v6.scope_id(),
                                    0,
                                    "ambiguous overlap snapshot fabricated scope_id {}",
                                    v6.scope_id()
                                );
                            }
                        }
                    }
                }
            } else {
                let query = EndpointQuery {
                    host: host.to_owned(),
                    port,
                    address_family: family,
                    selection: EndpointSelection::Initial,
                    timeout: round_timeout,
                };
                let mut stream = drive_endpoints::<FuzzDnsTransport>(Arc::clone(&state), query);
                let mut finished = false;
                let drop_at = scenario
                    .drop_stream_after_polls
                    .map(|n| usize::from(n % 12));
                for step in 0..MAX_POLL_STEPS {
                    if drop_at == Some(step) {
                        break;
                    }
                    match Pin::new(&mut stream).poll_next(&mut cx) {
                        Poll::Ready(Some(Ok(answer))) => {
                            if let crate::endpoint_discovery::types::EndpointOutcome::Addresses(
                                addrs,
                            ) = &answer.outcome
                            {
                                verify_addr_consistency(addrs, port, family);
                            }
                        }
                        Poll::Ready(Some(Err(_))) => {}
                        Poll::Ready(None) => {
                            finished = true;
                            break;
                        }
                        Poll::Pending => {
                            let _ = advance_sim_to_next_timer();
                        }
                    }
                }
                if finished {
                    assert!(
                        Pin::new(&mut stream).poll_next(&mut cx).is_ready(),
                        "completed mDNS endpoint stream returned Pending after None"
                    );
                } else {
                    assert!(
                        drop_at.is_some(),
                        "mDNS drive_endpoints failed to terminate within {MAX_POLL_STEPS} polls"
                    );
                }
                drop(stream);
            }
        }

        let (leaked_sockets, leaked_mdns, leaked_timers, leaked_probes) = with_sim(|sim| {
            (
                sim.active_udp_sockets,
                sim.active_mdns_sockets,
                sim.active_timers,
                sim.active_route_probes,
            )
        });
        assert_eq!(
            leaked_sockets, 0,
            "mDNS engine leaked {leaked_sockets} UDP socket(s)"
        );
        assert_eq!(
            leaked_mdns, 0,
            "mDNS engine leaked {leaked_mdns} mDNS socket(s)"
        );
        assert_eq!(
            leaked_timers, 0,
            "mDNS engine leaked {leaked_timers} timer(s)"
        );
        assert_eq!(
            leaked_probes, 0,
            "mDNS engine leaked {leaked_probes} route probe(s)"
        );
    }
}
