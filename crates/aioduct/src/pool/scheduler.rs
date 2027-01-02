//! Physical capacity and FIFO assignment of native dials, H1 senders and H2/H3 exchanges.
//!
//! Each physical record owns its capacity through setup, use and disposal.
//! A started candidate releases its slot when both its tasks and I/O have
//! been disposed. Multiplexed exchanges can share one physical record.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::mem;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::h2_exchange::ExchangeUnavailable;
use super::{IdleConnection, PoolKey, PoolOrigin, ProxyRoute};
use crate::core::time::MonoTime;
use crate::observer::EndpointNotification;
use crate::runtime::RuntimeCompletion;
use crate::runtime::task_group::TaskGroup;
use crate::runtime::time::MonoClock;
use crate::runtime::transport::{DialTicket, DisposalReceipt};

#[cfg(feature = "rustls")]
mod aliases;
mod cache;
mod inventory;
#[cfg(feature = "__fuzz")]
pub(crate) mod membership;
#[cfg(not(feature = "__fuzz"))]
mod membership;
#[cfg(any(test, feature = "__fuzz"))]
mod supervisor;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod supervisor_fuzz_shim;
mod tcp;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod tcp_acquire_fuzz_shim;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod tcp_race_fuzz_shim;
#[cfg(all(feature = "__fuzz", not(target_arch = "wasm32")))]
pub(crate) mod tcp_wait_fuzz_shim;

#[cfg(any(feature = "rustls", test, feature = "__bench", feature = "__fuzz"))]
pub(super) use cache::AliasCheckout;
pub(super) use cache::{CacheCheckout, CacheMetadata, CachePolicy, CheckinResult, SpareDemand};
pub(super) use membership::Recovery;
pub(in crate::pool) use membership::{Balance, PoolMember};
use membership::{Candidates, DialOutcome, Eligibility, Failure, FailureSource};
pub(crate) use membership::{MemberPublisher, RecoveryPeers, RetryPeers, TriedMembers};
pub(super) use tcp::H1Offer;
pub(crate) use tcp::{BalancedDial, DialCandidates};

/// Protocol preference for a physical dial reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DialProtocol {
    /// Negotiate according to the request's protocol hint.
    Negotiate,
    /// This physical attempt can no longer produce an H2 stream.
    Http1Only,
}

/// Protocol lookup/fallback never changes a physical transport's owner.
/// TLS configuration and SNI policy are fixed by the owning engine/pool.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CapacityKey {
    origin: PoolOrigin,
    route: ProxyRoute,
    forced_addr: Option<SocketAddr>,
    endpoint: Option<(String, u16)>,
    tcp_target: Option<(String, u16)>,
}

impl CapacityKey {
    fn matches(&self, key: &PoolKey) -> bool {
        self.origin == key.origin
            && self.route == key.proxy_route
            && self.forced_addr == key.forced_addr
            && self.endpoint == key.h3_endpoint
            && self.tcp_target == key.tcp_target
    }
}

impl From<&PoolKey> for CapacityKey {
    fn from(key: &PoolKey) -> Self {
        Self {
            origin: key.origin.clone(),
            route: key.proxy_route.clone(),
            forced_addr: key.forced_addr,
            endpoint: key.h3_endpoint.clone(),
            tcp_target: key.tcp_target.clone(),
        }
    }
}

#[cfg_attr(feature = "__fuzz", allow(missing_docs))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PhysicalId(u64);

#[cfg(feature = "__fuzz")]
#[allow(missing_docs)]
impl PhysicalId {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

type WaiterId = u64;

type DiscoveryTicket = (Option<MonoTime>, WaiterId);

struct DiscoveryWait<T> {
    pool: Weak<Mutex<State<T>>>,
    ticket: DiscoveryTicket,
}

impl<T> Drop for DiscoveryWait<T> {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
            state.discovery.remove(&self.ticket);
        }
    }
}

pub(super) struct Limits {
    /// Zero means unlimited physical capacity, not unlimited waiters.
    pub(super) connections: usize,
    pub(super) idle: usize,
    pub(super) waiters: usize,
    pub(super) idle_timeout: Duration,
    pub(super) lifetime: Option<Duration>,
}

#[cfg_attr(feature = "__fuzz", allow(missing_docs))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcquireRejection {
    Capacity,
    Http2Busy,
    Withdrawn,
    Stale,
    IncompatibleFamily,
    Exhausted,
    Isolated,
    QueueFull,
    Timeout,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Reserved,
    Dialing,
    Leased,
    // The dispatch pool or a returned response owns the protocol transport.
    Attached,
    Idle,
    Assigned,
    Closing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoDisposal {
    Pending,
    Disposed,
    Unconfirmed,
}

enum HttpUse {
    Establishing,
    H1Establishing,
    H1,
    Upgraded,
    Multiplex(Arc<super::ExchangeBudget>),
}

#[derive(Default)]
struct CapacityUsage {
    total: usize,
    // Idle transports selected to make room, still charged until disposal.
    reclaiming: usize,
    // Physical records that cannot yield an H2 stream: H1-only dials,
    // established H1 transports, and upgrades until physical disposal.
    h1_bound: usize,
}

// One counter per member generation. Multiplexed exchanges may finish on other
// runtimes after the scheduler has removed the physical record.
#[derive(Clone, Default)]
pub(super) struct MemberLoad(Arc<AtomicUsize>);

impl MemberLoad {
    pub(super) fn outstanding(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    pub(super) fn add(&self, count: usize) {
        self.0.fetch_add(count, Ordering::Relaxed);
    }

    pub(super) fn release(&self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

// One provisional dial or exclusive H1 exchange. A closing transport can
// still own a physical slot after its business load has been returned.
struct RequestLoad(MemberLoad);

impl Drop for RequestLoad {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct PhysicalRecord<T> {
    load: Option<RequestLoad>,
    reclaiming: bool,
    // Even a late H1 return must drain after its member recovers.
    withdrawn: bool,
    member: Option<PoolMember>,
    http: HttpUse,
    capacity: CapacityKey,
    lookup: PoolKey,
    phase: Phase,
    created: MonoTime,
    idle_since: MonoTime,
    value: Option<T>,
    group: TaskGroup,
    setup_owned: bool,
    io: IoDisposal,
    tasks_disposed: bool,
    assignee: Option<WaiterId>,
}

impl<T> PhysicalRecord<T> {
    fn expired(&self, limits: &Limits, native: Option<&NativeAdmission<T>>, now: MonoTime) -> bool {
        self.group.is_closing()
            || native.is_some_and(|cache| self.value.as_ref().is_some_and(|v| !(cache.ready)(v)))
            || limits.expired(self.created, self.idle_since, now)
    }
}

impl Limits {
    fn expired(&self, created: MonoTime, since: MonoTime, now: MonoTime) -> bool {
        since
            .checked_add(self.idle_timeout)
            .is_some_and(|end| now >= end)
            || self
                .lifetime
                .and_then(|limit| created.checked_add(limit))
                .is_some_and(|end| now >= end)
    }
}

enum Assignment<T> {
    Dial(PhysicalId),
    Reuse(PhysicalId),
    Stream(PhysicalId, T),
}

impl<T> Assignment<T> {
    fn id(&self) -> PhysicalId {
        match self {
            Self::Dial(id) | Self::Reuse(id) | Self::Stream(id, _) => *id,
        }
    }
}

struct Waiter<T> {
    balance: Option<Balance>,
    // Only a failed physical reservation warrants evicting a different member.
    needs_slot: bool,
    member: Option<PoolMember>,
    // A negotiated fallback informs only the current cohort, never later requests.
    h1_peer: Option<SocketAddr>,
    key: PoolKey,
    reuse: bool,
    #[cfg(feature = "rustls")]
    discover_alternate: Option<bool>,
    // None means no applicable finite deadline.
    deadline: Option<MonoTime>,
    assignment: Option<Assignment<T>>,
    waker: Option<Waker>,
}

impl<T> Waiter<T> {
    // A balanced H3 ticket's selected address only sets its current timer.
    // It can take returned credit on any eligible member of this service.
    fn awaits_stream(&self, key: &PoolKey, member: Option<PoolMember>) -> bool {
        self.reuse
            && self.assignment.is_none()
            && (self.member == member
                || (self.balance.is_some() && key.h3_endpoint.is_some() && member.is_some()))
            && self.key.shares_streams_with(key)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ReuseTarget {
    Exact(Option<PoolMember>),
    BalancedH3,
}

/// Ordered waiters retain their original ticket through pre-claim invalidation.
/// There is no request/body owner in this table.
pub(super) struct State<T> {
    clock: MonoClock,
    #[cfg(feature = "rustls")]
    this: Weak<Mutex<Self>>,
    #[cfg(feature = "rustls")]
    aliases: aliases::AliasWaiters,
    limits: Limits,
    native: Option<NativeAdmission<T>>,
    // The single native sender cache. A physical record owns a sender only
    // during an exclusive handoff, never a second copy of an H2/H3 sender.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) cached: HashMap<PoolKey, VecDeque<IdleConnection<T>>>,
    #[cfg(not(any(test, feature = "__fuzz")))]
    cached: HashMap<PoolKey, VecDeque<IdleConnection<T>>>,
    recycled_queue: Option<VecDeque<IdleConnection<T>>>,
    members: membership::PoolMembership,
    negotiating: HashMap<(CapacityKey, Option<PoolMember>), PhysicalId>,
    h2_limit: NonZeroUsize,
    closed: bool,
    next_id: u64,
    latest_ticket_value: u64,
    latest_ticket: Option<Arc<AtomicU64>>,
    physical: HashMap<PhysicalId, PhysicalRecord<T>>,
    counts: HashMap<CapacityKey, CapacityUsage>,
    // Alternates wait for a physical slot or a reusable sender. Wake them
    // through Effects after FIFO assignments and cache updates are complete.
    dial_capacity: HashMap<CapacityKey, event_listener::Event>,
    idle: HashMap<PoolKey, VecDeque<PhysicalId>>,
    waiters: BTreeMap<WaiterId, Waiter<T>>,
    discovery: BTreeMap<DiscoveryTicket, PoolKey>,
    waiter_deadlines: BTreeSet<(MonoTime, WaiterId)>,
    deadline_changed: Option<Arc<event_listener::Event>>,
    waiting: HashMap<CapacityKey, VecDeque<WaiterId>>,
}

impl<T> State<T> {
    pub(super) fn now(&self) -> MonoTime {
        self.clock.now()
    }
}

/// Unclaimed native senders return to the ordinary cache with their original
/// idle timestamp. Only an assigned sender lives in the physical registry.
pub(super) struct NativeAdmission<T> {
    pub(super) queue_h1: bool,
    pub(super) put: fn(T, PoolKey, MonoTime),
    pub(super) ready: fn(&T) -> bool,
    pub(super) h1_id: fn(&T) -> Option<PhysicalId>,
    pub(super) stream: fn(&T, Option<WaiterId>) -> Result<T, ExchangeUnavailable>,
    pub(super) refund_offer: fn(&mut T),
}

struct CacheReturn<T> {
    put: fn(T, PoolKey, MonoTime),
    value: T,
    key: PoolKey,
    since: MonoTime,
}

struct EffectsInner<T> {
    endpoint_events: Vec<EndpointNotification>,
    #[cfg(feature = "rustls")]
    alias_checks: Vec<aliases::Check<T>>,
    cache: Vec<CacheReturn<T>>,
    close: Vec<TaskGroup>,
    dispose: Vec<T>,
    wake: Vec<Waker>,
    discard_wakers: Vec<Waker>,
    changed: HashSet<CapacityKey>,
    trim: HashSet<PoolKey>,
    notify_dial: Vec<event_listener::Event>,
    notify_deadline: Option<Arc<event_listener::Event>>,
}

impl<T> Default for EffectsInner<T> {
    fn default() -> Self {
        Self {
            #[cfg(feature = "rustls")]
            alias_checks: Vec::new(),
            endpoint_events: Vec::new(),
            cache: Vec::new(),
            close: Vec::new(),
            dispose: Vec::new(),
            wake: Vec::new(),
            discard_wakers: Vec::new(),
            changed: HashSet::new(),
            trim: HashSet::new(),
            notify_dial: Vec::new(),
            notify_deadline: None,
        }
    }
}

/// Arbitrary destructors and wakers must run after the state mutex is released.
/// Lazily boxed so steady-state checkouts and checkins avoid allocating or
/// initializing collections when no deferred work is produced.
pub(super) struct Effects<T>(Option<Box<EffectsInner<T>>>);

impl<T> Default for Effects<T> {
    #[inline]
    fn default() -> Self {
        Self(None)
    }
}

impl<T> Effects<T> {
    #[cold]
    fn alloc_inner(&mut self) -> &mut EffectsInner<T> {
        self.0
            .get_or_insert_with(|| Box::new(EffectsInner::default()))
    }

    #[inline]
    fn inner_mut(&mut self) -> &mut EffectsInner<T> {
        if self.0.is_some() {
            match self.0.as_deref_mut() {
                Some(inner) => return inner,
                None => unreachable!("checked above"),
            }
        }
        self.alloc_inner()
    }

    #[cfg(feature = "rustls")]
    fn push_alias_check(&mut self, check: aliases::Check<T>) {
        self.inner_mut().alias_checks.push(check);
    }

    #[cfg(all(
        test,
        any(feature = "tokio", feature = "smol", feature = "compio"),
        feature = "rustls"
    ))]
    fn alias_check_len(&self) -> usize {
        self.0
            .as_deref()
            .map_or(0, |inner| inner.alias_checks.len())
    }

    fn push_endpoint(&mut self, notification: EndpointNotification) {
        self.inner_mut().endpoint_events.push(notification);
    }

    fn push_cache(&mut self, entry: CacheReturn<T>) {
        self.inner_mut().cache.push(entry);
    }

    fn push_close(&mut self, group: TaskGroup) {
        self.inner_mut().close.push(group);
    }

    fn push_dispose(&mut self, value: T) {
        self.inner_mut().dispose.push(value);
    }

    fn return_stream(&mut self, native: Option<&NativeAdmission<T>>, mut stream: T) {
        if let Some(native) = native {
            (native.refund_offer)(&mut stream);
        }
        self.push_dispose(stream);
    }

    fn push_wake(&mut self, waker: Waker) {
        self.inner_mut().wake.push(waker);
    }

    fn push_discard_waker(&mut self, waker: Waker) {
        self.inner_mut().discard_wakers.push(waker);
    }

    fn insert_changed(&mut self, key: CapacityKey) {
        self.inner_mut().changed.insert(key);
    }

    fn insert_trim(&mut self, key: PoolKey) {
        self.inner_mut().trim.insert(key);
    }

    fn extend_notify(&mut self, iter: impl IntoIterator<Item = event_listener::Event>) {
        for event in iter {
            self.inner_mut().notify_dial.push(event);
        }
    }

    fn notify_deadline(&mut self, event: Option<&Arc<event_listener::Event>>) {
        if let Some(event) = event {
            let slot = &mut self.inner_mut().notify_deadline;
            if slot.is_none() {
                *slot = Some(Arc::clone(event));
            }
        }
    }

    fn take_changed(&mut self) -> Option<HashSet<CapacityKey>> {
        let inner = self.0.as_deref_mut()?;
        if inner.changed.is_empty() {
            None
        } else {
            Some(mem::take(&mut inner.changed))
        }
    }

    fn take_trim(&mut self) -> Option<HashSet<PoolKey>> {
        let inner = self.0.as_deref_mut()?;
        if inner.trim.is_empty() {
            None
        } else {
            Some(mem::take(&mut inner.trim))
        }
    }

    #[inline]
    pub(super) fn run(self) {
        if let Some(inner) = self.0 {
            Self::run_inner(inner);
        }
    }

    #[cold]
    fn run_inner(inner: Box<EffectsInner<T>>) {
        #[cfg(feature = "rustls")]
        let mut this = Self(Some(inner));
        #[cfg(feature = "rustls")]
        loop {
            let check = this
                .0
                .as_deref_mut()
                .and_then(|inner| inner.alias_checks.pop());
            let Some(check) = check else { break };
            check.run(&mut this);
        }
        #[cfg(feature = "rustls")]
        let Some(inner) = this.0 else { return };
        let inner = *inner;
        for entry in inner.cache {
            (entry.put)(entry.value, entry.key, entry.since);
        }
        for group in inner.close {
            group.retire();
        }
        drop(inner.dispose);
        drop(inner.discard_wakers);
        for event in inner.notify_dial {
            event.notify(usize::MAX);
        }
        if let Some(event) = inner.notify_deadline {
            event.notify(usize::MAX);
        }
        for waker in inner.wake {
            waker.wake();
        }
        for notification in inner.endpoint_events {
            notification.deliver();
        }
    }
}

pub(super) struct Scheduler<T>(Arc<Mutex<State<T>>>, MonoClock);

impl<T> Clone for Scheduler<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), self.1)
    }
}

fn retire_state<T>(pool: &Mutex<State<T>>, id: PhysicalId) {
    let mut effects = Effects::default();
    {
        let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = state.now();
        state.retire(id, &mut effects);
        state.schedule(now, &mut effects);
    }
    effects.run();
}

impl<T> Scheduler<T> {
    #[inline]
    pub(super) fn assert_runtime<R: RuntimeCompletion>(&self) {
        self.1.assert_runtime::<R>();
    }

    #[inline]
    pub(super) fn clock_for_runtime<R: RuntimeCompletion>(&self) -> MonoClock {
        self.1.clock_for_runtime::<R>()
    }

    #[inline]
    pub(super) fn now(&self) -> MonoTime {
        self.1.now()
    }

    fn lock_state(&self) -> MutexGuard<'_, State<T>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.lock_state()
    }

    pub(super) fn new(limits: Limits, clock: MonoClock) -> Self {
        Self(
            Arc::new_cyclic(|_this| {
                Mutex::new(State {
                    clock,
                    #[cfg(feature = "rustls")]
                    this: _this.clone(),
                    #[cfg(feature = "rustls")]
                    aliases: Default::default(),
                    limits,
                    native: None,
                    cached: HashMap::new(),
                    recycled_queue: None,
                    h2_limit: NonZeroUsize::MIN,
                    members: membership::PoolMembership::default(),
                    negotiating: HashMap::new(),
                    closed: false,
                    next_id: 0,
                    latest_ticket_value: 0,
                    latest_ticket: None,
                    physical: HashMap::new(),
                    counts: HashMap::new(),
                    dial_capacity: HashMap::new(),
                    idle: HashMap::new(),
                    waiters: BTreeMap::new(),
                    discovery: BTreeMap::new(),
                    waiter_deadlines: BTreeSet::new(),
                    deadline_changed: None,
                    waiting: HashMap::new(),
                })
            }),
            clock,
        )
    }

    // A DNS follower consumes the same budget as a FIFO waiter, but cannot
    // accept a transport yet. Its own deadline timer drives its wakeup.
    pub(super) fn wait_for_discovery(
        &self,
        key: PoolKey,
        deadline: Option<MonoTime>,
    ) -> Option<impl Drop + use<T>> {
        let mut effects = Effects::default();
        let ticket = {
            let mut state = self.lock_state();
            let now = state.now();
            (!state.waiters_full(now, &mut effects)).then(|| {
                let ticket = (deadline, state.next_id());
                state.discovery.insert(ticket, key);
                DiscoveryWait {
                    pool: Arc::downgrade(&self.0),
                    ticket,
                }
            })
        };
        effects.run();
        ticket
    }

    /// Native admission selects queueing separately from the deadline.
    /// The reaper also expires finite tickets when the caller stops polling.
    pub(super) fn acquire(&self, key: PoolKey, deadline: Option<MonoTime>) -> Acquire<T> {
        Acquire {
            balance: None,
            member: None,
            member_until: None,
            pool: Arc::downgrade(&self.0),
            key,
            reuse: true,
            queue: deadline.is_some(),
            join_recovery: true,
            deadline,
            ticket: None,
            completed: false,
        }
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn expire(&self, now: MonoTime) {
        let mut effects = Effects::default();
        self.expire_handoffs(now, &mut effects);
        effects.run();
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn expire_handoffs(
        &self,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) -> Option<MonoTime> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let next = state.expire(now, effects);
        state.schedule(now, effects);
        next
    }

    #[cfg(all(test, feature = "rustls"))]
    pub(super) fn wake_reaper(&self, effects: &mut Effects<T>) {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        effects.notify_deadline(state.deadline_changed.as_ref());
    }

    /// Take a consistent snapshot for the pool's single reaper. The listener owns
    /// only the notification, so sleeping never keeps a physical record alive.
    pub(super) fn listen_for_deadline(&self) -> (Option<MonoTime>, event_listener::EventListener) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let listener = state
            .deadline_changed
            .get_or_insert_with(Default::default)
            .listen();
        (
            state.waiter_deadlines.first().map(|&(end, _)| end),
            listener,
        )
    }

    pub(super) fn stop_deadline_watch(&self) {
        let changed = self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .deadline_changed
            .take();
        if let Some(changed) = changed {
            changed.notify(1);
        }
    }

    /// A FIFO timeout only needs to visit due tickets and their capacity keys.
    pub(super) fn expire_waiters(&self, now: MonoTime) {
        let mut effects = Effects::default();
        {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.expire_waiters(now, &mut effects);
            state.schedule(now, &mut effects);
        }
        effects.run();
    }

    /// Remove eligibility immediately; capacity survives until actual cleanup.
    pub(super) fn retire(&self, id: PhysicalId) {
        retire_state(&self.0, id);
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn close(&self) {
        let mut effects = Effects::default();
        {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            effects.extend_notify(state.dial_capacity.drain().map(|(_, event)| event));
            state.waiter_deadlines.clear();
            effects.notify_deadline(state.deadline_changed.as_ref());
            for waiter in mem::take(&mut state.waiters).into_values() {
                if let Some(Assignment::Stream(_, value)) = waiter.assignment {
                    effects.push_dispose(value);
                }
                if let Some(waker) = waiter.waker {
                    effects.push_wake(waker);
                }
            }
            state.waiting.clear();
            #[cfg(feature = "rustls")]
            {
                state.aliases = Default::default();
            }
            let ids: Vec<_> = state.physical.keys().copied().collect();
            for id in ids {
                state.retire(id, &mut effects);
            }
        }
        effects.run();
    }
}

impl<T> State<T> {
    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        // Never reuse an ID: delayed disposal notifications must not address a
        // replacement transport. Exhaustion needs 2^64 acquisitions per pool.
        self.next_id = id
            .checked_add(1)
            .unwrap_or_else(|| unreachable!("pool identity space exhausted"));
        id
    }

    fn has_physical_capacity(&self, capacity: &CapacityKey) -> bool {
        self.limits.connections == 0
            || self
                .counts
                .get(capacity)
                .is_none_or(|usage| usage.total < self.limits.connections)
    }

    fn reserve(
        &mut self,
        key: &PoolKey,
        member: Option<PoolMember>,
        protocol: DialProtocol,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) -> Option<PhysicalId> {
        let capacity = CapacityKey::from(key);
        if !self.has_physical_capacity(&capacity) {
            return None;
        }
        let id = PhysicalId(self.next_id());
        let h1_bound = key.h3_endpoint.is_none()
            && (protocol == DialProtocol::Http1Only || !key.allows_tcp_h2());
        let usage = self.counts.entry(capacity.clone()).or_default();
        usage.total += 1;
        if h1_bound {
            usage.h1_bound += 1;
            self.wake_h1_capped_waiters(&capacity, effects);
        }
        self.physical.insert(
            id,
            PhysicalRecord {
                load: member.and_then(|id| self.members.charge(key, id)),
                reclaiming: false,
                withdrawn: false,
                member,
                http: if h1_bound {
                    HttpUse::H1Establishing
                } else {
                    HttpUse::Establishing
                },
                capacity,
                lookup: key.clone(),
                phase: Phase::Reserved,
                created: now,
                idle_since: now,
                value: None,
                group: TaskGroup::default(),
                setup_owned: false,
                io: IoDisposal::Pending,
                tasks_disposed: false,
                assignee: None,
            },
        );
        Some(id)
    }

    fn wake_for_spare(&mut self, capacity: CapacityKey, effects: &mut Effects<T>) {
        if let Some(tickets) = self.waiting.get(&capacity) {
            for id in tickets {
                if let Some(waiter) = self.waiters.get_mut(id)
                    && waiter.needs_slot
                    && waiter.assignment.is_none()
                    && let Some(waker) = waiter.waker.take()
                {
                    effects.push_wake(waker);
                    break;
                }
            }
        }
        effects.insert_changed(capacity);
    }

    fn h1_cap_is_terminal(&self, capacity: &CapacityKey) -> bool {
        self.limits.connections != 0
            && self.native.as_ref().is_some_and(|native| !native.queue_h1)
            && self
                .counts
                .get(capacity)
                .is_some_and(|usage| usage.h1_bound >= self.limits.connections)
    }

    fn wake_h1_capped_waiters(&mut self, capacity: &CapacityKey, effects: &mut Effects<T>) {
        if !self.h1_cap_is_terminal(capacity) {
            return;
        }
        let now = self.now();
        let Self {
            waiting,
            waiters,
            members,
            ..
        } = self;
        for ticket in waiting.get(capacity).into_iter().flatten() {
            if let Some(waiter) = waiters.get_mut(ticket)
                && waiter.reuse
                && waiter.key.can_negotiate_h1()
                && waiter.assignment.is_none()
                && !waiter.member.is_some_and(|member| {
                    matches!(
                        members.eligibility(&waiter.key, member, now),
                        Eligibility::Recovering(_) | Eligibility::Due(_)
                    )
                })
                && let Some(waker) = waiter.waker.take()
            {
                effects.push_wake(waker);
            }
        }
    }

    fn cached_entry_by_stream_id<'a>(
        cached: &'a HashMap<PoolKey, VecDeque<IdleConnection<T>>>,
        key: &PoolKey,
        id: PhysicalId,
    ) -> Option<&'a IdleConnection<T>> {
        cached
            .get(key)
            .and_then(|queue| queue.iter().find(|entry| entry.stream_id == Some(id)))
    }

    fn awaits_reuse(&self, key: &PoolKey, member: Option<PoolMember>) -> bool {
        self.waiting
            .get(&CapacityKey::from(key))
            .is_some_and(|tickets| {
                tickets
                    .iter()
                    .any(|id| self.waiters[id].awaits_stream(key, member))
            })
    }

    /// Reserve a local exchange or report how many accepting connections
    /// were full. A retiring connection does not count toward expansion.
    fn try_stream(
        &mut self,
        key: &PoolKey,
        member: Option<PoolMember>,
        ticket: Option<WaiterId>,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) -> Result<Assignment<T>, usize> {
        #[cfg(not(feature = "rustls"))]
        let _ = now;
        let native = self
            .native
            .as_ref()
            .unwrap_or_else(|| unreachable!("native stream admission"));
        let (ready, stream) = (native.ready, native.stream);
        let mut eligible = 0;
        let mut owner = key.clone();
        for protocol in key.stream_hints() {
            owner.protocol = protocol;
            let Some(len) = self.cached.get(&owner).map(VecDeque::len) else {
                continue;
            };
            for i in (0..len).rev() {
                let Some(id) = self.cached[&owner][i].stream_id else {
                    continue;
                };
                if !self
                    .physical
                    .get(&id)
                    .is_some_and(|r| r.phase == Phase::Attached && r.member == member)
                {
                    continue;
                }
                #[cfg(feature = "rustls")]
                self.offer_alias_streams(id, ticket, now, effects);
                let source = &self.cached[&owner][i].connection;
                if ready(source) {
                    match stream(source, ticket) {
                        Ok(stream) => {
                            // A racing QUIC handshake may be relying on this
                            // sender's last free stream as its warm fallback.
                            if member.is_some()
                                && key.h3_endpoint.is_some()
                                && !self.dial_capacity.is_empty()
                                && let Some(record) = self.physical.get(&id)
                                && self.dial_capacity.contains_key(&record.capacity)
                                && let HttpUse::Multiplex(budget) = &record.http
                                && budget.availability(None).is_err()
                            {
                                effects.extend_notify(self.dial_capacity.remove(&record.capacity));
                            }
                            return Ok(Assignment::Stream(id, stream));
                        }
                        Err(ExchangeUnavailable::Full) => eligible += 1,
                        Err(ExchangeUnavailable::Ineligible) => continue,
                    }
                }
            }
        }
        Err(eligible)
    }

    /// Return the number of full H2 senders when no connection can be reused.
    ///
    /// # Panics
    ///
    /// Each ID in the idle queue must reference a registered physical connection.
    fn try_reuse(
        &mut self,
        key: &PoolKey,
        member: Option<PoolMember>,
        now: MonoTime,
        effects: &mut Effects<T>,
        ticket: Option<WaiterId>,
    ) -> Result<Assignment<T>, usize> {
        if let Some(h1_key) = key.h1_reuse_key().as_deref() {
            while let Some(id) = self.idle.get_mut(h1_key).and_then(|queue| {
                let index = queue
                    .iter()
                    .rposition(|id| self.physical[id].member == member)?;
                queue.remove(index)
            }) {
                if self.idle.get(h1_key).is_some_and(VecDeque::is_empty) {
                    self.idle.remove(h1_key);
                }
                let record = &self.physical[&id];
                if self.expired(record, now) {
                    self.retire(id, effects);
                    continue;
                }
                let record = self
                    .physical
                    .get_mut(&id)
                    .unwrap_or_else(|| unreachable!("idle index must reference a physical record"));
                record.load = member.and_then(|id| self.members.charge(key, id));
                record.phase = Phase::Assigned;
                return Ok(Assignment::Reuse(id));
            }
            if let Some(assignment) = self.try_cached_h1(Some(h1_key), member, now, effects) {
                return Ok(assignment);
            }
        }
        if key.allows_multiplex() && self.native.is_some() {
            return self.try_stream(key, member, ticket, now, effects);
        }
        Err(0)
    }

    fn assign(
        &mut self,
        key: &PoolKey,
        member: Option<PoolMember>,
        now: MonoTime,
        effects: &mut Effects<T>,
        reuse: bool,
        ticket: Option<WaiterId>,
    ) -> Result<Assignment<T>, AcquireRejection> {
        let recovery = match member.map(|id| self.members.eligibility(key, id, now)) {
            Some(Eligibility::Recovering(_)) => return Err(AcquireRejection::Http2Busy),
            Some(Eligibility::Cooling) => return Err(AcquireRejection::Isolated),
            Some(Eligibility::Due(_)) => member,
            _ => None,
        };
        let mut negotiation = None;
        if reuse {
            let full = if recovery.is_some() {
                0
            } else {
                match self.try_reuse(key, member, now, effects, ticket) {
                    Ok(assignment) => return Ok(assignment),
                    Err(full) => full,
                }
            };
            // Only TCP H2 shares a negotiation. Each QUIC dial owns its candidates.
            if key.allows_tcp_h2() && self.native.is_some() {
                let scope = (CapacityKey::from(key), member);
                if full >= self.h2_limit.get() || self.negotiating.contains_key(&scope) {
                    return Err(AcquireRejection::Http2Busy);
                }
                negotiation = Some(scope);
            }
        }
        let id = self
            .reserve(key, member, DialProtocol::Negotiate, now, effects)
            .ok_or(AcquireRejection::Capacity)?;
        if let Some(member) = recovery
            && !self.members.start_recovery(key, member, id, now)
        {
            self.retire(id, effects);
            return Err(AcquireRejection::Isolated);
        }
        if let Some(scope) = negotiation {
            self.negotiating.insert(scope, id);
        }
        Ok(Assignment::Dial(id))
    }

    fn expired(&self, record: &PhysicalRecord<T>, now: MonoTime) -> bool {
        record.expired(&self.limits, self.native.as_ref(), now)
    }

    fn remove_idle(&mut self, id: PhysicalId, key: &PoolKey) {
        if let Some(queue) = self.idle.get_mut(key) {
            queue.retain(|item| *item != id);
            if queue.is_empty() {
                self.idle.remove(key);
            }
        }
    }

    /// A withdrawn multiplexed sender may still have live exchanges. Only pending
    /// assignments revert to their original ticket. Transport disposal is separate.
    fn withdraw_streams(&mut self, id: PhysicalId, effects: &mut Effects<T>) {
        let Some(record) = self.physical.get(&id) else {
            return;
        };
        if !matches!(record.http, HttpUse::Multiplex(_)) {
            return;
        }
        let capacity = record.capacity.clone();
        if record.member.is_some() && capacity.endpoint.is_some() {
            effects.extend_notify(self.dial_capacity.remove(&capacity));
        }
        #[cfg(feature = "rustls")]
        self.withdraw_aliases(id, effects);
        if let Some(ids) = self.waiting.get(&capacity) {
            for ticket in ids {
                let waiter = self
                    .waiters
                    .get_mut(ticket)
                    .unwrap_or_else(|| unreachable!("registered waiter"));
                if matches!(&waiter.assignment, Some(Assignment::Stream(physical, _)) if *physical == id)
                    && let Some(Assignment::Stream(_, value)) = waiter.assignment.take()
                {
                    effects.return_stream(self.native.as_ref(), value);
                    #[cfg(feature = "rustls")]
                    self.aliases.retry(*ticket);
                }
            }
        }
        effects.insert_changed(capacity);
    }

    fn remove_record(&mut self, id: PhysicalId, effects: &mut Effects<T>) {
        self.withdraw_streams(id, effects);
        let Some(mut record) = self.physical.remove(&id) else {
            return;
        };
        effects.insert_changed(record.capacity.clone());
        self.remove_idle(id, &record.lookup);
        let count = self
            .counts
            .get_mut(&record.capacity)
            .unwrap_or_else(|| unreachable!("every physical record has a capacity charge"));
        count.total -= 1;
        if record.reclaiming {
            count.reclaiming -= 1;
        }
        if matches!(
            record.http,
            HttpUse::H1Establishing | HttpUse::H1 | HttpUse::Upgraded
        ) {
            count.h1_bound -= 1;
        }
        if count.total == 0 {
            self.counts.remove(&record.capacity);
        }
        effects.extend_notify(self.dial_capacity.remove(&record.capacity));
        if let Some(value) = record.value.take() {
            effects.push_dispose(value);
        }
        effects.push_close(record.group);
    }

    fn clear_negotiation(
        &mut self,
        key: &PoolKey,
        member: Option<PoolMember>,
        id: PhysicalId,
    ) -> bool {
        let negotiation = (CapacityKey::from(key), member);
        if self.negotiating.get(&negotiation) != Some(&id) {
            return false;
        }
        self.negotiating.remove(&negotiation);
        true
    }

    fn retire(&mut self, id: PhysicalId, effects: &mut Effects<T>) {
        let Some(record) = self.physical.get_mut(&id) else {
            return;
        };
        if record.phase == Phase::Closing {
            return;
        }
        let unused_reservation = record.phase == Phase::Reserved;
        let member = record.member;
        record.load = None;
        record.phase = Phase::Closing;
        let key = record.lookup.clone();
        let assignee = record.assignee.take();
        effects.insert_changed(record.capacity.clone());
        effects.push_close(record.group.clone());
        if let Some(value) = record.value.take() {
            effects.push_dispose(value);
        }
        self.withdraw_streams(id, effects);
        if unused_reservation {
            if let Some(member) = member {
                self.members.finish_recovery(&key, member, id, None);
            }
            self.clear_negotiation(&key, member, id);
        }
        self.remove_idle(id, &key);
        #[cfg(feature = "rustls")]
        if let Some(ticket) = assignee {
            self.aliases.retry(ticket);
        }
        if let Some(waiter) = assignee.and_then(|id| self.waiters.get_mut(&id)) {
            waiter.assignment = None;
            // Preserve its ticket/deadline/budget; the next schedule pass
            // selects this waiter before younger eligible waiters.
        }
        if unused_reservation {
            self.remove_record(id, effects);
        }
    }

    fn release_if_disposed(&mut self, id: PhysicalId, effects: &mut Effects<T>) {
        let Some(record) = self.physical.get(&id) else {
            return;
        };
        if !record.setup_owned && record.io == IoDisposal::Disposed && record.tasks_disposed {
            self.remove_record(id, effects);
        }
    }

    fn return_assignment(&mut self, assignment: Assignment<T>, effects: &mut Effects<T>) {
        match assignment {
            Assignment::Dial(id) => self.retire(id, effects),
            Assignment::Stream(_, stream) => effects.return_stream(self.native.as_ref(), stream),
            Assignment::Reuse(id) => {
                if let Some(record) = self.physical.get_mut(&id)
                    && record.phase == Phase::Assigned
                {
                    record.load = None;
                    record.phase = Phase::Idle;
                    record.assignee = None;
                    effects.extend_notify(self.dial_capacity.remove(&record.capacity));
                    effects.insert_changed(record.capacity.clone());
                    effects.insert_trim(record.lookup.clone());
                    // A cancelled handoff is not activity: keep idle_since.
                    let key = record.lookup.clone();
                    let idle_since = record.idle_since;
                    let queue = self.idle.entry(key).or_default();
                    let index = queue
                        .iter()
                        .position(|id| self.physical[id].idle_since > idle_since)
                        .unwrap_or(queue.len());
                    queue.insert(index, id);
                }
            }
        }
    }

    fn cancel_waiter(&mut self, id: WaiterId, wake: bool, effects: &mut Effects<T>) {
        if let Some(waiter) = self.remove_waiter(id) {
            let capacity = CapacityKey::from(&waiter.key);
            if waiter.key.h3_endpoint.is_some() && waiter.assignment.is_none() {
                // A queued H3 ticket can block a backup without holding a slot.
                effects.extend_notify(self.dial_capacity.remove(&capacity));
            }
            effects.insert_changed(capacity);
            if let Some(waker) = waiter.waker {
                if wake {
                    effects.push_wake(waker);
                } else {
                    effects.push_discard_waker(waker);
                }
            }
            if let Some(assignment) = waiter.assignment {
                self.return_assignment(assignment, effects);
            }
        }
    }

    fn remove_waiter(&mut self, id: WaiterId) -> Option<Waiter<T>> {
        let waiter = self.waiters.remove(&id)?;
        #[cfg(feature = "rustls")]
        self.aliases
            .remove(id, &waiter.key, waiter.discover_alternate.is_some());
        if let Some(end) = waiter.deadline {
            self.waiter_deadlines.remove(&(end, id));
        }
        let capacity = CapacityKey::from(&waiter.key);
        if let Some(queue) = self.waiting.get_mut(&capacity) {
            queue.retain(|item| *item != id);
            if queue.is_empty() {
                self.waiting.remove(&capacity);
            }
        }
        Some(waiter)
    }

    fn waiters_full(&mut self, now: MonoTime, effects: &mut Effects<T>) -> bool {
        if self.waiters.len() + self.discovery.len() < self.limits.waiters {
            return false;
        }
        // A stalled executor may still own an expired wait guard.
        // Reclaim one slot for this caller. Unbounded waits sort before
        // finite ones and must not hide an expired ticket.
        if let Some((&ticket @ (Some(_), _), _)) = self
            .discovery
            .range(..=(Some(now), WaiterId::MAX))
            .next_back()
        {
            self.discovery.remove(&ticket);
            return false;
        }
        if !self.waiters.is_empty() {
            self.expire_waiters(now, effects);
            self.schedule(now, effects);
        }
        self.waiters.len() + self.discovery.len() >= self.limits.waiters
    }

    fn expire_waiters(&mut self, now: MonoTime, effects: &mut Effects<T>) {
        while let Some(&(end, id)) = self.waiter_deadlines.first()
            && end <= now
        {
            self.cancel_waiter(id, true, effects);
        }
    }

    fn handoff_deadline(&self, record: &PhysicalRecord<T>) -> Option<MonoTime> {
        record
            .idle_since
            .checked_add(self.limits.idle_timeout)
            .into_iter()
            .chain(
                self.limits
                    .lifetime
                    .and_then(|limit| record.created.checked_add(limit)),
            )
            .min()
    }

    fn expire(&mut self, now: MonoTime, effects: &mut Effects<T>) -> Option<MonoTime> {
        self.expire_waiters(now, effects);
        let mut next = None;
        let mut expired = Vec::new();
        for (id, record) in &self.physical {
            if matches!(record.phase, Phase::Idle | Phase::Assigned) {
                if self.expired(record, now) {
                    expired.push(*id);
                } else if let Some(end) = self.handoff_deadline(record) {
                    next = Some(next.map_or(end, |at: MonoTime| at.min(end)));
                }
            }
        }
        for id in expired {
            self.retire(id, effects);
        }
        next
    }

    /// Record the outcome of an assignment attempt and defer the caller's wake.
    ///
    /// # Panics
    ///
    /// The scheduler lock must protect both the registered ticket and the
    /// physical record backing an exclusive offer throughout assignment.
    fn update_waiter(
        &mut self,
        id: WaiterId,
        member: Option<PoolMember>,
        assignment: Option<Assignment<T>>,
        needs_slot: bool,
        effects: &mut Effects<T>,
    ) {
        let waiter = self
            .waiters
            .get_mut(&id)
            .unwrap_or_else(|| unreachable!("waiter remains registered under the pool lock"));
        // A new member can have an earlier cutoff. A new demand for a
        // physical slot requires revisiting the idle cache after unlock.
        let retargeted = waiter.member != member;
        let revisit_cache = needs_slot
            && !waiter.needs_slot
            && (member.is_some() || waiter.key.h3_endpoint.is_none());
        if retargeted {
            waiter.member = member;
            waiter.h1_peer = None;
        }
        waiter.needs_slot = needs_slot;
        if let Some(offer) = &assignment
            && !matches!(offer, Assignment::Stream(_, _))
        {
            self.physical
                .get_mut(&offer.id())
                .unwrap_or_else(|| unreachable!("assignment must reference a physical record"))
                .assignee = Some(id);
        }
        if (retargeted || revisit_cache || assignment.is_some())
            && let Some(waker) = waiter.waker.take()
        {
            effects.push_wake(waker);
        }
        if let Some(offer) = assignment {
            waiter.assignment = Some(offer);
        }
    }

    /// Recheck an unclaimed dial after a sender publication or credit return.
    /// Restart the FIFO if the dial lost its expansion slot.
    ///
    /// # Panics
    ///
    /// The ticket and its reserved dial must remain registered under this lock.
    fn reconsider_dial(
        &mut self,
        id: WaiterId,
        dial: PhysicalId,
        capacity: &CapacityKey,
        now: MonoTime,
        effects: &mut Effects<T>,
    ) -> ControlFlow<()> {
        let waiter = &self.waiters[&id];
        let key = waiter.key.clone();
        let member = waiter.member;
        let balance = waiter.balance.clone();
        // A stream on an untried peer or the preferred family can become
        // available after the dial was reserved but before its claim.
        let previous = balance
            .as_ref()
            .zip(member)
            .is_some_and(|(filter, selected)| filter.recovery_peers.contains(&key, selected));
        let fallback = previous
            || balance
                .as_ref()
                .zip(member)
                .is_some_and(|(filter, selected)| {
                    self.members.is_fallback_dial(&key, selected, filter, now)
                });
        let warm = |state: &mut Self, effects: &mut Effects<T>| {
            let balance = balance.as_ref()?;
            let target = state
                .select_member(
                    &key,
                    capacity,
                    balance,
                    Candidates::Warm {
                        auto_h1: None,
                        exclude: None,
                        within: None,
                    },
                    Some(id),
                    now,
                )
                .ok()?;
            // A dial already owns a slot. Preserve its recovery preference
            // when a stream on a previously tried peer becomes available.
            if !previous && balance.recovery_peers.contains(&key, target) {
                return None;
            }
            let offer = state
                .try_reuse(&key, Some(target), now, effects, Some(id))
                .ok()?;
            Some((Some(target), offer))
        };
        let (target, offer) = if fallback && let Some(replacement) = warm(self, effects) {
            replacement
        } else {
            match self.try_stream(&key, member, Some(id), now, effects) {
                Ok(stream) => (member, stream),
                Err(full) if key.allows_tcp_h2() && full >= self.h2_limit.get() => {
                    // A fresh connection can fill the last place while this dial
                    // is reserved. Return its slot before reconsidering demand.
                    self.retire(dial, effects);
                    return ControlFlow::Break(());
                }
                // Expansions yield to reuse. Ordinary cold members still compete on load.
                Err(full) if full != 0 && !fallback => {
                    let Some(replacement) = warm(self, effects) else {
                        return ControlFlow::Continue(());
                    };
                    replacement
                }
                Err(_) => return ControlFlow::Continue(()),
            }
        };
        self.retire(dial, effects);
        if target != member {
            self.members.advance(&key, balance.as_ref(), target);
        }
        self.update_waiter(
            id,
            target,
            Some(offer),
            /* needs_slot */ false,
            effects,
        );
        ControlFlow::Continue(())
    }

    fn schedule(&mut self, now: MonoTime, effects: &mut Effects<T>) {
        if self.closed {
            return;
        }
        // Only touched capacity domains participate in ordinary acquisition.
        // A maintenance pass may scan all records, but the hot path does not.
        while let Some(changed) = effects.take_changed() {
            for capacity in changed {
                // A younger ticket can hold the only dial slot usable by an
                // older ticket. Reclaim all invalid offers before assigning any.
                let mut pending = self.waiting.get(&capacity).cloned().unwrap_or_default();
                pending.retain(|&id| {
                    let waiter = &self.waiters[&id];
                    if waiter.deadline.is_some_and(|end| now >= end) {
                        self.cancel_waiter(id, true, effects);
                        return false;
                    }
                    waiter.member.is_none() || self.recheck_waiter(id, now, effects)
                });
                let mut blocked_reuse = HashSet::new();
                for id in pending {
                    let waiter = &self.waiters[&id];
                    let member = waiter.member;
                    if let Some(assignment) = &waiter.assignment {
                        let record = &self.physical[&assignment.id()];
                        // This pass runs under the claim lock. Check the actual
                        // transport as well as the ticket's current destination.
                        if record.member != member {
                            let waiter = self.waiters.get_mut(&id).unwrap_or_else(|| {
                                unreachable!("the assigned waiter is registered")
                            });
                            if let Some(stale) = waiter.assignment.take() {
                                self.return_assignment(stale, effects);
                            }
                            effects.insert_changed(capacity.clone());
                            continue;
                        }
                        // A recovery must actually establish a new transport.
                        // A cached sender cannot serve as proof of recovery.
                        if member.is_some_and(|member| {
                            self.members.eligibility(&waiter.key, member, now)
                                == Eligibility::Recovering(assignment.id())
                        }) {
                            continue;
                        }
                        // A reserved dial has not started I/O. A returned H1 can
                        // satisfy the same ticket even if disposal freed a slot first.
                        let replace_dial = matches!(assignment, Assignment::Dial(_))
                            && waiter.reuse
                            && waiter.key.h1_reuse_key().is_some_and(|h1_key| {
                                self.idle.get(h1_key.as_ref()).is_some_and(|idle| {
                                    idle.iter().any(|id| self.physical[id].member == member)
                                })
                            });
                        if replace_dial
                            || (record.phase == Phase::Assigned && self.expired(record, now))
                        {
                            self.retire(assignment.id(), effects);
                        } else if let Assignment::Dial(dial) = *assignment
                            && waiter.reuse
                            && (waiter.key.allows_tcp_h2()
                                || (member.is_some() && waiter.key.h3_endpoint.is_some()))
                            && self.native.is_some()
                        {
                            if self
                                .reconsider_dial(id, dial, &capacity, now, effects)
                                .is_break()
                            {
                                break;
                            }
                            continue;
                        } else if matches!(assignment, Assignment::Stream(_, _))
                            && !Self::cached_entry_by_stream_id(
                                &self.cached,
                                &record.lookup,
                                assignment.id(),
                            )
                            .is_some_and(|entry| {
                                let source = &entry.connection;
                                self.native
                                    .as_ref()
                                    .is_some_and(|cache| (cache.ready)(source))
                            })
                        {
                            self.withdraw_streams(assignment.id(), effects);
                        } else {
                            continue;
                        }
                    }
                    #[cfg(feature = "rustls")]
                    if self.retry_alias_assignment(id, now, effects) {
                        continue;
                    }
                    let waiter = &self.waiters[&id];
                    let key = waiter.key.clone();
                    let reuse = waiter.reuse;
                    let balance = waiter.balance.clone();
                    let member = if let Some(filter) = &balance {
                        let Ok(selected) = self.select_member(
                            &key,
                            &capacity,
                            filter,
                            Candidates::for_request(reuse, None),
                            Some(id),
                            now,
                        ) else {
                            continue;
                        };
                        Some(selected)
                    } else {
                        member
                    };
                    let managed_h3 = member.is_some() && key.h3_endpoint.is_some();
                    let result = if reuse
                        && (blocked_reuse.contains(&(key.protocol, ReuseTarget::Exact(member)))
                            || (managed_h3
                                && blocked_reuse
                                    .contains(&(key.protocol, ReuseTarget::BalancedH3))))
                    {
                        // The older ticket already represents any demand for a slot.
                        Err(AcquireRejection::Http2Busy)
                    } else {
                        self.assign(&key, member, now, effects, reuse, Some(id))
                    };
                    // Compatible H2 hints share one future negotiation, even
                    // before a physical slot exists to register its leader.
                    let needs_slot = matches!(result, Err(AcquireRejection::Capacity))
                        && !(reuse
                            && key.allows_tcp_h2()
                            && key.stream_hints().any(|hint| {
                                blocked_reuse.contains(&(hint, ReuseTarget::Exact(member)))
                            }));
                    if result.is_ok() {
                        self.members.advance(&key, balance.as_ref(), member);
                    } else if reuse && key.allows_multiplex() {
                        let target = if managed_h3 && balance.is_some() {
                            ReuseTarget::BalancedH3
                        } else {
                            ReuseTarget::Exact(member)
                        };
                        blocked_reuse.insert((key.protocol, target));
                    }
                    self.update_waiter(id, member, result.ok(), needs_slot, effects);
                }
                // A provisional assignment can mask the transition to a full H1
                // cap. Re-evaluate after revocation and any replacement offers.
                self.wake_h1_capped_waiters(&capacity, effects);
            }
        }
        // Direct handoff precedes the per-key idle cap, including idle=0.
        if let Some(trim) = effects.take_trim() {
            for key in trim {
                if let Some(cache) = &self.native {
                    for id in self.idle.remove(&key).into_iter().flatten() {
                        let record = self.physical.get_mut(&id).unwrap_or_else(|| {
                            unreachable!("the idle index references a physical record")
                        });
                        record.phase = Phase::Attached;
                        effects.push_cache(CacheReturn {
                            put: cache.put,
                            value: record.value.take().unwrap_or_else(|| {
                                unreachable!("an idle H1 record owns its sender")
                            }),
                            key: key.clone(),
                            since: record.idle_since,
                        });
                    }
                    continue;
                }
                let evicted: Vec<_> = self
                    .idle
                    .get_mut(&key)
                    .map(|queue| {
                        let overflow = queue.len().saturating_sub(self.limits.idle);
                        queue.drain(..overflow).collect()
                    })
                    .unwrap_or_default();
                if self.idle.get(&key).is_some_and(VecDeque::is_empty) {
                    self.idle.remove(&key);
                }
                for id in evicted {
                    self.retire(id, effects);
                }
            }
        }
    }
}

impl<T> Drop for State<T> {
    fn drop(&mut self) {
        // Last pool owner vanished; no mutex is held here. All external
        // acquisitions/completions hold Weak references and become tombstones.
        for record in self.physical.values() {
            // A returned response or upgraded stream can outlive its client.
            if record.phase != Phase::Attached {
                record.group.retire();
            }
        }
        for waiter in mem::take(&mut self.waiters).into_values() {
            if let Some(waker) = waiter.waker {
                waker.wake();
            }
        }
    }
}

pub(super) enum Acquired<T> {
    Dial(Reservation<T>),
    Reuse(Lease<T>),
    Stream(T, PoolKey),
}

pub(super) struct Acquire<T> {
    pub(super) balance: Option<Balance>,
    pub(super) member: Option<PoolMember>,
    pub(super) member_until: Option<MonoTime>,
    pool: Weak<Mutex<State<T>>>,
    key: PoolKey,
    deadline: Option<MonoTime>,
    reuse: bool,
    queue: bool,
    pub(super) join_recovery: bool,
    ticket: Option<WaiterId>,
    completed: bool,
}

impl<T> Future for Acquire<T> {
    type Output = Result<Acquired<T>, AcquireRejection>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut waker = Some(cx.waker().clone());
        let mut effects = Effects::default();
        loop {
            if let ControlFlow::Break(result) =
                this.poll_deferred_with(None, &mut waker, &mut effects, None)
            {
                effects.run();
                return result;
            }
        }
    }
}

impl<T> Acquire<T> {
    #[cfg(test)]
    fn poll_with_clock(
        &mut self,
        cx: &mut Context<'_>,
        mut clock: impl FnMut() -> MonoTime,
    ) -> Poll<Result<Acquired<T>, AcquireRejection>> {
        let mut waker = Some(cx.waker().clone());
        let mut effects = Effects::default();
        loop {
            if let ControlFlow::Break(result) =
                self.poll_deferred_with(Some(&mut clock), &mut waker, &mut effects, None)
            {
                effects.run();
                return result;
            }
        }
    }

    /// The initial cache lookup and registration can also hold the native idle
    /// mutex. Defer user wakers, disposal and cache returns until both unlock.
    /// On a change of initial destination, repeat the lookup before reserving
    /// capacity so the new member's cached H1 gets the same chance at reuse.
    pub(super) fn poll_deferred(
        &mut self,
        waker: &mut Option<Waker>,
        effects: &mut Effects<T>,
        auto_h1: Option<&PoolKey>,
    ) -> ControlFlow<Poll<Result<Acquired<T>, AcquireRejection>>> {
        self.poll_deferred_with(None, waker, effects, auto_h1)
    }

    fn poll_deferred_with(
        &mut self,
        clock: Option<&mut dyn FnMut() -> MonoTime>,
        waker: &mut Option<Waker>,
        effects: &mut Effects<T>,
        auto_h1: Option<&PoolKey>,
    ) -> ControlFlow<Poll<Result<Acquired<T>, AcquireRejection>>> {
        assert!(!self.completed, "acquisition polled after completion");
        let Some(pool) = self.pool.upgrade() else {
            self.completed = true;
            return ControlFlow::Break(Poll::Ready(Err(AcquireRejection::Closed)));
        };
        let result = {
            enum PollClock<'a> {
                Custom(&'a mut dyn FnMut() -> MonoTime),
                Pool(MonoClock),
            }
            let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
            let mut source = match clock {
                Some(clock) => PollClock::Custom(clock),
                None => PollClock::Pool(state.clock),
            };
            let mut sample = || match &mut source {
                PollClock::Custom(clock) => clock(),
                PollClock::Pool(clock) => clock.now(),
            };
            // Time spent waiting for the scheduler lock cannot extend a DNS permission.
            let now = sample();
            let capacity = CapacityKey::from(&self.key);
            if state.waiting.contains_key(&capacity) {
                effects.insert_changed(capacity.clone());
                state.schedule(now, effects);
            }
            let mut needs_slot = false;
            let window = self.member_window(&mut state, &capacity, now, auto_h1);
            self.member_until = window.ok().flatten();
            // Re-sample after scheduling or reserving a sender. The cutoff and
            // the stale-use transition belong to this same claim.
            let timed_claim =
                self.member_until.is_some() || (self.member.is_some() && state.members.observing);
            let mut claim_time = || if timed_claim { sample() } else { now };
            let joining = self.member.is_some_and(|selected| {
                match state.members.eligibility(&self.key, selected, now) {
                    Eligibility::Recovering(_) => true,
                    // A cancelled recovery may still own the last slot until
                    // its transport confirms disposal. Preserve the FIFO.
                    Eligibility::Due(_) => self.ticket.is_some(),
                    Eligibility::Cooling | Eligibility::Ready => false,
                }
            });
            if state.closed {
                Poll::Ready(Err(AcquireRejection::Closed))
            } else if self.deadline.is_some_and(|deadline| now >= deadline) {
                Poll::Ready(Err(AcquireRejection::Timeout))
            } else if let Err(error) = window {
                if let Some(id) = self.ticket {
                    state.cancel_waiter(id, false, effects);
                    state.schedule(now, effects);
                } else if self.balance.is_none()
                    && error == AcquireRejection::Stale
                    && let Some(next) = state.members.first_eligible(&self.key, now)
                {
                    self.member = Some(next);
                    return ControlFlow::Continue(());
                }
                Poll::Ready(Err(error))
            } else if let Some(id) = self.ticket {
                #[cfg(feature = "rustls")]
                let checking = state.aliases.checking(id);
                #[cfg(not(feature = "rustls"))]
                let checking = false;
                let at_h1_cap = self.key.can_negotiate_h1() && state.h1_cap_is_terminal(&capacity);
                // Scheduling can span a DNS cutoff, even while holding this lock.
                // Keep the offer on its original ticket for FIFO revocation.
                let claimed_at = claim_time();
                if self.member_until.is_some_and(|end| claimed_at >= end) {
                    return ControlFlow::Continue(());
                }
                if let Some(waiter) = state.waiters.get_mut(&id) {
                    if !checking && let Some(assignment) = waiter.assignment.take() {
                        let waiter = state.remove_waiter(id).unwrap_or_else(|| {
                            unreachable!("waiter remains registered under the pool lock")
                        });
                        if let Some(waker) = waiter.waker {
                            effects.push_discard_waker(waker);
                        }
                        let peer = match waiter.member {
                            Some(member)
                                if waiter.reuse && matches!(assignment, Assignment::Dial(_)) =>
                            {
                                state.members.h1_peer(&self.key, member, id)
                            }
                            _ => waiter.h1_peer,
                        };
                        Poll::Ready(Ok(
                            state.claim(&self.pool, assignment, peer, claimed_at, effects)
                        ))
                    } else if waiter.assignment.is_none()
                        && !joining
                        && (!self.queue || (waiter.reuse && at_h1_cap))
                    {
                        state.cancel_waiter(id, false, effects);
                        state.schedule(now, effects);
                        Poll::Ready(Err(AcquireRejection::Capacity))
                    } else {
                        if let Some(previous) = mem::replace(&mut waiter.waker, waker.take()) {
                            effects.push_discard_waker(previous);
                        }
                        Poll::Pending
                    }
                } else {
                    Poll::Ready(Err(AcquireRejection::Timeout))
                }
            } else if !(self.reuse
                && self.key.allows_multiplex()
                && state.awaits_reuse(&self.key, self.member))
                && let Ok(assignment) = self
                    .initial_assignment(&mut state, now, effects, auto_h1)
                    .inspect_err(|reason| needs_slot = *reason == AcquireRejection::Capacity)
            {
                // A stream can first become available after its member expires.
                // Refund the reservation before retrying the full lookup.
                let claimed_at = claim_time();
                if self.member_until.is_some_and(|end| claimed_at >= end) {
                    state.return_assignment(assignment, effects);
                    state.schedule(sample(), effects);
                    return ControlFlow::Continue(());
                }
                state
                    .members
                    .advance(&self.key, self.balance.as_ref(), self.member);
                Poll::Ready(Ok(
                    state.claim(&self.pool, assignment, None, claimed_at, effects)
                ))
            } else if joining && !self.join_recovery {
                Poll::Ready(Err(AcquireRejection::Isolated))
            } else if self.queue
                && !joining
                && self.reuse
                && self.key.can_negotiate_h1()
                && state.h1_cap_is_terminal(&capacity)
            {
                Poll::Ready(Err(AcquireRejection::Capacity))
            } else if self.queue || joining {
                if state.waiters_full(now, effects) {
                    Poll::Ready(Err(AcquireRejection::QueueFull))
                } else {
                    let id = state.next_id();
                    if let Some(end) = self.deadline {
                        if state
                            .waiter_deadlines
                            .first()
                            .is_none_or(|&(first, _)| end < first)
                        {
                            effects.notify_deadline(state.deadline_changed.as_ref());
                        }
                        state.waiter_deadlines.insert((end, id));
                    }
                    state.waiters.insert(
                        id,
                        Waiter {
                            balance: self.balance.clone(),
                            needs_slot,
                            member: self.member,
                            h1_peer: None,
                            key: self.key.clone(),
                            reuse: self.reuse,
                            #[cfg(feature = "rustls")]
                            discover_alternate: None,
                            deadline: self.deadline,
                            assignment: None,
                            waker: waker.take(),
                        },
                    );
                    state.waiting.entry(capacity).or_default().push_back(id);
                    state.latest_ticket_value = id;
                    if let Some(slot) = &state.latest_ticket {
                        slot.store(id, Ordering::Release);
                    }
                    self.ticket = Some(id);
                    Poll::Pending
                }
            } else if self.reuse
                && self.key.allows_tcp_h2()
                && state.has_physical_capacity(&capacity)
            {
                Poll::Ready(Err(AcquireRejection::Http2Busy))
            } else {
                Poll::Ready(Err(AcquireRejection::Capacity))
            }
        };
        if result.is_ready() {
            self.completed = true;
            self.ticket = None;
        }
        ControlFlow::Break(result)
    }

    fn initial_assignment(
        &self,
        state: &mut State<T>,
        now: MonoTime,
        effects: &mut Effects<T>,
        auto_h1: Option<&PoolKey>,
    ) -> Result<Assignment<T>, AcquireRejection> {
        // An H3 version fallback may reuse the selected member's idle H1
        // on the original automatic route. Dials and FIFO tickets stay H1-only.
        if auto_h1.is_some()
            && self
                .member
                .is_none_or(|member| state.members.claim_window(&self.key, member, now).is_ok())
            && let Some(assignment) = state.try_cached_h1(auto_h1, self.member, now, effects)
        {
            return Ok(assignment);
        }
        state.assign(&self.key, self.member, now, effects, self.reuse, None)
    }
}

impl<T> State<T> {
    /// # Panics
    ///
    /// Each assignment must still reference its physical record under this lock.
    fn claim(
        &mut self,
        pool: &Weak<Mutex<State<T>>>,
        assignment: Assignment<T>,
        h1_peer: Option<SocketAddr>,
        claimed_at: MonoTime,
        effects: &mut Effects<T>,
    ) -> Acquired<T> {
        let id = assignment.id();
        let record = self
            .physical
            .get_mut(&id)
            .unwrap_or_else(|| unreachable!("assignment must reference a physical record"));
        if !matches!(assignment, Assignment::Dial(_))
            && let Some(member) = record.member
        {
            self.members
                .claimed(&record.lookup, member, claimed_at, effects);
        }
        if !matches!(assignment, Assignment::Stream(..)) {
            record.assignee = None;
        }
        match assignment {
            Assignment::Stream(_, stream) => Acquired::Stream(stream, record.lookup.clone()),
            Assignment::Dial(_) => Acquired::Dial(Reservation {
                recovery: record.member.and_then(|member| {
                    (self.members.eligibility(&record.lookup, member, claimed_at)
                        == Eligibility::Recovering(id))
                    .then_some(id)
                }),
                member: record.member,
                h1_peer,
                pool: pool.clone(),
                id,
                armed: true,
            }),
            Assignment::Reuse(_) => {
                record.phase = if self.native.is_some() {
                    Phase::Attached
                } else {
                    Phase::Leased
                };
                Acquired::Reuse(Lease {
                    pool: pool.clone(),
                    id,
                    owned: record
                        .value
                        .take()
                        .map(|sender| (sender, record.lookup.clone())),
                })
            }
        }
    }
}

impl<T> Drop for Acquire<T> {
    fn drop(&mut self) {
        if let Some(id) = self.ticket.take()
            && let Some(pool) = self.pool.upgrade()
        {
            let mut effects = Effects::default();
            {
                let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
                let now = state.now();
                state.cancel_waiter(id, false, &mut effects);
                state.schedule(now, &mut effects);
            }
            effects.run();
        }
    }
}

pub(super) struct Reservation<T> {
    pub(super) recovery: Option<PhysicalId>,
    pub(super) member: Option<PoolMember>,
    h1_peer: Option<SocketAddr>,
    pool: Weak<Mutex<State<T>>>,
    pub(in crate::pool) id: PhysicalId,
    armed: bool,
}

/// Keep receipt handling identical for Send and local supervisors.
pub(crate) struct DialObservation<T> {
    completion: Completion<T>,
    receipt: DisposalReceipt,
}

impl<T> DialObservation<T> {
    async fn observe_io(self) {
        let completion = self.completion;
        if self.receipt.disposed().await.is_ok() {
            completion.io_disposed();
        } else {
            // Stop admission even when cleanup failed. The record keeps its charge.
            completion.report(Disposed::Unconfirmed);
        }
    }

    pub(crate) async fn run(self) {
        let completion = self.completion.clone();
        self.observe_io().await;
        completion.tasks_disposed().await;
    }
}

impl<T> Reservation<T> {
    /// Start accounting before the ticket can escape to a connector layer.
    fn begin(self) -> Result<(Candidate<T>, DialTicket, DialObservation<T>), AcquireRejection> {
        let candidate = self.start()?;
        let completion = candidate.completion();
        let (ticket, receipt) = DialTicket::new();
        completion.group.bind_transport(ticket.control().clone());
        Ok((
            candidate,
            ticket,
            DialObservation {
                completion,
                receipt,
            },
        ))
    }

    #[cfg(test)]
    pub(super) fn start_with_ticket(
        self,
    ) -> Result<(Candidate<T>, DialTicket, impl Future<Output = ()> + use<T>), AcquireRejection>
    {
        let (candidate, ticket, observation) = self.begin()?;
        Ok((candidate, ticket, observation.observe_io()))
    }

    /// Call BEFORE creating/polling one socket candidate, never around a whole
    /// multi-address race. An unstarted reservation is safe to return on Drop.
    pub(super) fn start(mut self) -> Result<Candidate<T>, AcquireRejection> {
        let pool = self.pool.upgrade().ok_or(AcquireRejection::Closed)?;
        let group = {
            let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
            let now = state.now();
            if let Some(record) = state.physical.get(&self.id)
                && let Some(member) = record.member
            {
                state
                    .members
                    .setup_window(&record.lookup, member, now, self.recovery)?;
            }
            let Some(record) = state.physical.get_mut(&self.id) else {
                return Err(if self.member.is_some() && !state.closed {
                    AcquireRejection::Withdrawn
                } else {
                    AcquireRejection::Closed
                });
            };
            if record.phase != Phase::Reserved {
                return Err(AcquireRejection::Closed);
            }
            record.setup_owned = true;
            record.phase = Phase::Dialing;
            record.group.clone()
        };
        self.armed = false;
        Ok(Candidate {
            recovery: self.recovery,
            completion: Completion {
                pool: self.pool.clone(),
                id: self.id,
                group,
            },
            armed: true,
        })
    }
}

impl<T> Drop for Reservation<T> {
    fn drop(&mut self) {
        if self.armed
            && let Some(pool) = self.pool.upgrade()
        {
            retire_state(&pool, self.id);
        }
    }
}

pub(crate) struct Candidate<T> {
    recovery: Option<PhysicalId>,
    completion: Completion<T>,
    armed: bool,
}

impl<T> Candidate<T> {
    pub(super) fn completion(&self) -> Completion<T> {
        self.completion.clone()
    }

    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn establish(self, value: T) -> Result<Lease<T>, AcquireRejection> {
        self.establish_with(value, |_, _| {})
    }

    /// Establish a lease, giving the caller a chance to dispose of `value` if
    /// the candidate was closed while the result was in flight. The callback
    /// runs after the scheduler lock is released, so it may request cleanup or
    /// wake another owner without re-entering the state machine.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn establish_with<D>(
        mut self,
        value: T,
        dispose: D,
    ) -> Result<Lease<T>, AcquireRejection>
    where
        D: FnOnce(T, Completion<T>),
    {
        let completion = self.completion.clone();
        let Some(pool) = self.completion.pool.upgrade() else {
            dispose(value, completion);
            return Err(AcquireRejection::Closed);
        };
        let owner = {
            let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
            match state.physical.get_mut(&self.completion.id) {
                Some(record) if record.phase == Phase::Dialing && !record.group.is_closing() => {
                    record.phase = Phase::Leased;
                    record.setup_owned = false;
                    Some(record.lookup.clone())
                }
                _ => None,
            }
        };
        let Some(owner) = owner else {
            dispose(value, completion);
            return Err(AcquireRejection::Closed);
        };
        self.armed = false;
        Ok(Lease {
            pool: self.completion.pool.clone(),
            id: self.completion.id,
            owned: Some((value, owner)),
        })
    }
}

impl<T> Drop for Candidate<T> {
    fn drop(&mut self) {
        if self.armed {
            self.completion.report(Disposed::Setup);
        }
    }
}

enum Disposed {
    Unconfirmed,
    Setup,
    Io,
    Tasks,
}

/// Weak, idempotent completion address. Adapters, not application handles,
/// supply disposal facts. There is deliberately no completion in this Drop.
pub(super) struct Completion<T> {
    pool: Weak<Mutex<State<T>>>,
    pub(super) id: PhysicalId,
    pub(super) group: TaskGroup,
}

impl<T> Clone for Completion<T> {
    fn clone(&self) -> Self {
        Self {
            pool: self.pool.clone(),
            id: self.id,
            group: self.group.clone(),
        }
    }
}

impl<T> Completion<T> {
    /// The adapter must call this only after actual resource disposal, including
    /// pending native operations. A wrapper Drop, read error or driver result
    /// is insufficient when underlying resources can outlive that event.
    pub(super) fn io_disposed(&self) {
        self.report(Disposed::Io);
    }

    pub(super) async fn tasks_disposed(&self) {
        self.group.drained().await;
        self.report(Disposed::Tasks);
    }

    fn report(&self, disposed: Disposed) {
        let Some(pool) = self.pool.upgrade() else {
            self.group.retire();
            return;
        };
        let mut effects = Effects::default();
        {
            let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
            state.retire(self.id, &mut effects);
            if let Some(record) = state.physical.get_mut(&self.id) {
                match disposed {
                    Disposed::Unconfirmed => {
                        if record.io == IoDisposal::Pending {
                            record.io = IoDisposal::Unconfirmed;
                            let capacity = record.capacity.clone();
                            if mem::take(&mut record.reclaiming) {
                                // This slot stays charged indefinitely. It can no
                                // longer satisfy a waiter for a future dial.
                                if let Some(usage) = state.counts.get_mut(&capacity) {
                                    usage.reclaiming -= 1;
                                }
                                state.wake_for_spare(capacity.clone(), &mut effects);
                            }
                            effects.extend_notify(state.dial_capacity.remove(&capacity));
                        }
                    }
                    Disposed::Setup => record.setup_owned = false,
                    Disposed::Io => {
                        if record.io == IoDisposal::Pending {
                            record.io = IoDisposal::Disposed;
                        }
                    }
                    Disposed::Tasks => record.tasks_disposed = true,
                }
                state.release_if_disposed(self.id, &mut effects);
            }
            let now = state.now();
            state.schedule(now, &mut effects);
        }
        effects.run();
    }
}

pub(super) struct Lease<T> {
    pool: Weak<Mutex<State<T>>>,
    pub(super) id: PhysicalId,
    owned: Option<(T, PoolKey)>,
}

impl<T> Lease<T> {
    #[cfg(test)]
    pub(super) fn value_mut(&mut self) -> &mut T {
        self.owned
            .as_mut()
            .map(|(value, _)| value)
            .unwrap_or_else(|| unreachable!("lease value is only taken by consuming checkin"))
    }

    /// Adapter-confirmed H1 readiness is required before returning a lease.
    /// Rekeying updates lookup only; the original CapacityKey stays charged.
    #[cfg(any(test, feature = "__fuzz"))]
    pub(super) fn checkin(mut self, key: PoolKey) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut effects = Effects::default();
        {
            let mut state = pool.lock().unwrap_or_else(|e| e.into_inner());
            let now = state.now();
            let lifetime = state.limits.lifetime;
            if let Some(record) = state.physical.get_mut(&self.id)
                && record.phase == Phase::Leased
            {
                if !record.capacity.matches(&key)
                    || record.group.is_closing()
                    || lifetime
                        .and_then(|limit| record.created.checked_add(limit))
                        .is_some_and(|end| now >= end)
                {
                    // Exclusive H1 reuse cannot create cross-origin aliases.
                    state.retire(self.id, &mut effects);
                } else {
                    record.lookup = key.clone();
                    record.idle_since = now;
                    record.phase = Phase::Idle;
                    record.value = self.owned.take().map(|(value, _)| value);
                    effects.insert_changed(record.capacity.clone());
                    effects.insert_trim(key.clone());
                    state.idle.entry(key).or_default().push_back(self.id);
                }
                state.schedule(now, &mut effects);
            }
        }
        effects.run();
    }
}

impl<T> Drop for Lease<T> {
    fn drop(&mut self) {
        // Unreturned or abandoned leases initiate close, not slot release.
        if self.owned.is_some()
            && let Some(pool) = self.pool.upgrade()
        {
            retire_state(&pool, self.id);
        }
    }
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::cell::Cell;
    use std::collections::{HashSet, VecDeque};
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::num::NonZeroUsize;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use http::uri::{Authority, Scheme};

    use super::{
        Acquire, AcquireRejection, Acquired, Balance, Candidate, Candidates, Completion, Disposed,
        Effects, Failure, FailureSource, Lease, Limits, Phase, PhysicalId, PoolMember, Recovery,
        RecoveryPeers, Reservation, Scheduler, TriedMembers,
    };
    use crate::AddressFamily;
    use crate::body::BoxBodySend;
    use crate::core::time::MonoTime;
    use crate::endpoint_discovery::evidence::FamilyCoverage;
    use crate::endpoint_discovery::membership::Member;
    use crate::pool::fuzz_mock::{MockDriver, make_h1_conn, make_h2_conn};
    use crate::pool::scheduler::SpareDemand;
    use crate::pool::{
        ActiveStreamPermit, ConnectionPool, PoolKey, PoolOrigin, PooledConnection, ProtocolHint,
        TcpReuse,
    };
    use crate::runtime::time::MonoClock;

    thread_local! {
        static SCHEDULER_CLOCK: Cell<MonoTime> = const { Cell::new(MonoTime::ZERO) };
    }

    fn fuzz_now() -> MonoTime {
        SCHEDULER_CLOCK.with(Cell::get)
    }

    fn reset_clock() {
        SCHEDULER_CLOCK.with(|cell| cell.set(MonoTime::ZERO));
    }

    fn advance_clock(delta: Duration) {
        SCHEDULER_CLOCK.with(|cell| {
            cell.set(cell.get().saturating_add(delta));
        });
    }

    #[derive(Clone, Copy, Debug)]
    pub struct FuzzSchedulerLimits {
        pub connections: usize,
        pub idle: usize,
        pub waiters: usize,
        pub idle_timeout_ms: u64,
        pub lifetime_ms: Option<u64>,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzSchedulerOp {
        Acquire {
            key_idx: u8,
            deadline_ms: Option<u64>,
        },
        PollWaiter {
            idx: u8,
        },
        DropWaiter {
            idx: u8,
        },
        StartReservation {
            idx: u8,
        },
        DropReservation {
            idx: u8,
        },
        EstablishCandidate {
            idx: u8,
        },
        DropCandidate {
            idx: u8,
        },
        CheckinLease {
            idx: u8,
            rekey_idx: Option<u8>,
        },
        DropLease {
            idx: u8,
        },
        IoDisposed {
            idx: u8,
        },
        TasksDisposed {
            idx: u8,
        },
        Expire {
            advance_ms: u64,
        },
        RetireActive {
            idx: u8,
        },
        WaitForDiscovery {
            key_idx: u8,
            deadline_ms: Option<u64>,
        },
        DropDiscovery {
            idx: u8,
        },
        ListenDeadline {
            stop: bool,
        },
        CommitH1 {
            idx: u8,
        },
        UnconfirmedDisposal {
            idx: u8,
        },
        Close,
    }

    #[derive(Clone, Copy, Debug)]
    pub struct FuzzNativeLimits {
        pub max_connections: Option<u8>,
        pub max_idle: u8,
        pub max_waiters: u8,
        pub expand_to: u8,
        pub stream_limit: u8,
        pub idle_timeout_ms: u64,
        pub lifetime_ms: Option<u64>,
        pub wait_timeout_ms: Option<u64>,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum FuzzNativeOp {
        PublishMembers {
            origin_idx: u8,
            addr_mask: u8,
            bump_gen_mask: u8,
            until_ms: Option<u64>,
        },
        AcquireNative {
            origin_idx: u8,
            hint_idx: u8,
            reuse: bool,
            queue: bool,
            balanced: bool,
            family_idx: u8,
            member_slot: Option<u8>,
            deadline_ms: Option<u64>,
        },
        PollWaiter {
            idx: u8,
        },
        DropWaiter {
            idx: u8,
        },
        StartAndAttach {
            res_idx: u8,
            is_h2: bool,
            reusable: bool,
            commit_h1: bool,
            wrong_addr: bool,
        },
        DropReservation {
            idx: u8,
        },
        CheckoutCache {
            origin_idx: u8,
            hint_idx: u8,
            h1_fallback: bool,
        },
        CheckinOrDropConn {
            idx: u8,
            action: u8,
        },
        DropStreamPermit {
            idx: u8,
        },
        ReportFailure {
            origin_idx: u8,
            hint_idx: u8,
            target_idx: u8,
            by_candidate: bool,
            identity_failure: bool,
        },
        FinishRecovery {
            idx: u8,
            won: bool,
        },
        FinishNegotiation {
            origin_idx: u8,
            hint_idx: u8,
            comp_idx: u8,
            h1_peer: bool,
        },
        CloseDriver {
            idx: u8,
        },
        IoDisposed {
            idx: u8,
        },
        TasksDisposed {
            idx: u8,
        },
        RetireActive {
            idx: u8,
        },
        AdvanceAndReap {
            advance_ms: u64,
        },
        TakeSpareAndOfferH1 {
            origin_idx: u8,
            hint_idx: u8,
        },
        WaitForDiscovery {
            origin_idx: u8,
            deadline_ms: Option<u64>,
        },
        DropDiscovery {
            idx: u8,
        },
        DialOrderProbe {
            origin_idx: u8,
            hint_idx: u8,
            family_idx: u8,
            fresh: bool,
        },
        IsolationLadder {
            origin_idx: u8,
            hint_idx: u8,
            member_slot: u8,
            identity_first: bool,
            steps: u8,
        },
        CacheDeepOps {
            origin_idx: u8,
            hint_idx: u8,
            op_kind: u8,
        },
        TcpHelpersProbe {
            origin_idx: u8,
            hint_idx: u8,
            limit: u8,
        },
        SnapshotInventory,
    }

    trait HeldGuard {}
    impl<T: ?Sized> HeldGuard for T {}

    fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
        Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    fn finish_completion<T>(completion: &Completion<T>) {
        completion.io_disposed();
        let mut fut = std::pin::pin!(completion.tasks_disposed());
        let _ = fut.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    }

    fn assert_invariants<T>(pool: &Scheduler<T>, max_connections: usize, max_waiters: usize) {
        let state = pool.0.lock().unwrap_or_else(|e| e.into_inner());
        let total_charged: usize = state.counts.values().map(|usage| usage.total).sum();
        assert_eq!(
            state.physical.len(),
            total_charged,
            "physical record count must match sum of CapacityUsage::total"
        );
        for usage in state.counts.values() {
            if max_connections > 0 {
                assert!(
                    usage.total <= max_connections,
                    "capacity usage {} exceeded max_connections {}",
                    usage.total,
                    max_connections
                );
            }
            assert!(
                usage.reclaiming <= usage.total,
                "reclaiming {} exceeded total {}",
                usage.reclaiming,
                usage.total
            );
            assert!(
                usage.h1_bound <= usage.total,
                "h1_bound {} exceeded total {}",
                usage.h1_bound,
                usage.total
            );
        }
        if max_waiters > 0 {
            for queue in state.waiting.values() {
                assert!(
                    queue.len() <= max_waiters,
                    "per-key waiter queue {} exceeded max_waiters {}",
                    queue.len(),
                    max_waiters
                );
            }
        }
        let queued_total: usize = state.waiting.values().map(VecDeque::len).sum();
        assert_eq!(
            queued_total,
            state.waiters.len(),
            "waiting index length must equal waiters table length"
        );
        for ids in state.idle.values() {
            for id in ids {
                if let Some(record) = state.physical.get(id) {
                    assert!(
                        record.phase == Phase::Idle || record.phase == Phase::Closing,
                        "idle queue entry had unexpected phase {:?}",
                        record.phase
                    );
                }
            }
        }
    }

    pub fn run_scheduler_sequence(limits: FuzzSchedulerLimits, ops: &[FuzzSchedulerOp]) {
        reset_clock();

        let max_connections = limits.connections.min(6);
        let max_idle = limits.idle.min(6);
        let max_waiters = limits.waiters.min(8);
        let pool = Scheduler::<u64>::new(
            Limits {
                connections: max_connections,
                idle: max_idle,
                waiters: max_waiters,
                idle_timeout: Duration::from_millis(limits.idle_timeout_ms.clamp(1, 60_000)),
                lifetime: limits
                    .lifetime_ms
                    .map(|ms| Duration::from_millis(ms.clamp(1, 60_000))),
            },
            MonoClock::from_mono_fn(fuzz_now),
        );

        let keys = [
            PoolKey::new(Scheme::HTTP, Authority::from_static("alpha.example:80")),
            PoolKey::with_hint(
                Scheme::HTTP,
                Authority::from_static("alpha.example:80"),
                ProtocolHint::Http1,
            ),
            PoolKey::new(Scheme::HTTP, Authority::from_static("beta.example:80")),
            PoolKey::new(Scheme::HTTPS, Authority::from_static("gamma.example:443")),
            PoolKey::with_hint(
                Scheme::HTTPS,
                Authority::from_static("gamma.example:443"),
                ProtocolHint::Http2,
            ),
            PoolKey::with_hint(
                Scheme::HTTP,
                Authority::from_static("alpha.example:80"),
                ProtocolHint::AdaptiveH2c,
            ),
        ];

        let mut waiters: Vec<(Acquire<u64>, usize)> = Vec::new();
        let mut discovery_guards: Vec<Box<dyn HeldGuard>> = Vec::new();
        let mut reservations: Vec<(Reservation<u64>, usize)> = Vec::new();
        let mut candidates: Vec<(Candidate<u64>, usize)> = Vec::new();
        let mut leases: Vec<(Lease<u64>, usize)> = Vec::new();
        let mut completions: Vec<Completion<u64>> = Vec::new();
        let mut unconfirmed_ids: HashSet<PhysicalId> = HashSet::new();
        let mut next_value: u64 = 1;
        let mut closed = false;

        for &op in ops.iter().take(64) {
            match op {
                FuzzSchedulerOp::Acquire {
                    key_idx,
                    deadline_ms,
                } => {
                    let k_idx = usize::from(key_idx) % keys.len();
                    let deadline = deadline_ms
                        .map(|ms| fuzz_now().saturating_add(Duration::from_millis(ms.min(60_000))));
                    let mut acq = pool.acquire(keys[k_idx].clone(), deadline);
                    match poll_once(&mut acq) {
                        Poll::Pending => {
                            assert!(!closed, "acquire must not pend after scheduler.close()");
                            if waiters.len() < 16 {
                                waiters.push((acq, k_idx));
                            }
                        }
                        Poll::Ready(Ok(Acquired::Dial(res))) => reservations.push((res, k_idx)),
                        Poll::Ready(Ok(Acquired::Reuse(lease))) => leases.push((lease, k_idx)),
                        Poll::Ready(Ok(Acquired::Stream(_, _))) => {}
                        Poll::Ready(Err(err)) => {
                            if closed {
                                assert_eq!(
                                    err,
                                    AcquireRejection::Closed,
                                    "closed scheduler must fail acquires with Closed"
                                );
                            }
                        }
                    }
                }
                FuzzSchedulerOp::PollWaiter { idx } => {
                    if !waiters.is_empty() {
                        let i = usize::from(idx) % waiters.len();
                        let k_idx = waiters[i].1;
                        match poll_once(&mut waiters[i].0) {
                            Poll::Pending => {}
                            Poll::Ready(res) => {
                                drop(waiters.swap_remove(i));
                                match res {
                                    Ok(Acquired::Dial(r)) => reservations.push((r, k_idx)),
                                    Ok(Acquired::Reuse(lease)) => leases.push((lease, k_idx)),
                                    Ok(Acquired::Stream(_, _)) | Err(_) => {}
                                }
                            }
                        }
                    }
                }
                FuzzSchedulerOp::DropWaiter { idx } => {
                    if !waiters.is_empty() {
                        let i = usize::from(idx) % waiters.len();
                        drop(waiters.swap_remove(i));
                    }
                }
                FuzzSchedulerOp::StartReservation { idx } => {
                    if !reservations.is_empty() {
                        let i = usize::from(idx) % reservations.len();
                        let (res, k_idx) = reservations.swap_remove(i);
                        if let Ok(cand) = res.start() {
                            completions.push(cand.completion());
                            candidates.push((cand, k_idx));
                        }
                    }
                }
                FuzzSchedulerOp::DropReservation { idx } => {
                    if !reservations.is_empty() {
                        let i = usize::from(idx) % reservations.len();
                        drop(reservations.swap_remove(i));
                    }
                }
                FuzzSchedulerOp::EstablishCandidate { idx } => {
                    if !candidates.is_empty() {
                        let i = usize::from(idx) % candidates.len();
                        let (cand, k_idx) = candidates.swap_remove(i);
                        let val = next_value;
                        next_value = next_value.saturating_add(1);
                        if let Ok(lease) = cand.establish(val) {
                            leases.push((lease, k_idx));
                        }
                    }
                }
                FuzzSchedulerOp::DropCandidate { idx } => {
                    if !candidates.is_empty() {
                        let i = usize::from(idx) % candidates.len();
                        drop(candidates.swap_remove(i));
                    }
                }
                FuzzSchedulerOp::CheckinLease { idx, rekey_idx } => {
                    if !leases.is_empty() {
                        let i = usize::from(idx) % leases.len();
                        let (lease, orig_k) = leases.swap_remove(i);
                        let target_k = rekey_idx
                            .map(|k| usize::from(k) % keys.len())
                            .unwrap_or(orig_k);
                        lease.checkin(keys[target_k].clone());
                    }
                }
                FuzzSchedulerOp::DropLease { idx } => {
                    if !leases.is_empty() {
                        let i = usize::from(idx) % leases.len();
                        drop(leases.swap_remove(i));
                    }
                }
                FuzzSchedulerOp::IoDisposed { idx } => {
                    if !completions.is_empty() {
                        let i = usize::from(idx) % completions.len();
                        completions[i].io_disposed();
                    }
                }
                FuzzSchedulerOp::TasksDisposed { idx } => {
                    if !completions.is_empty() {
                        let i = usize::from(idx) % completions.len();
                        let mut fut = std::pin::pin!(completions[i].tasks_disposed());
                        let _ = fut.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                    }
                }
                FuzzSchedulerOp::Expire { advance_ms } => {
                    advance_clock(Duration::from_millis(advance_ms.min(60_000)));
                    let now = fuzz_now();
                    pool.expire(now);
                    pool.expire_waiters(now);
                }
                FuzzSchedulerOp::RetireActive { idx } => {
                    if !completions.is_empty() {
                        let i = usize::from(idx) % completions.len();
                        pool.retire(completions[i].id);
                    }
                }
                FuzzSchedulerOp::WaitForDiscovery {
                    key_idx,
                    deadline_ms,
                } => {
                    let k_idx = usize::from(key_idx) % keys.len();
                    let deadline = deadline_ms
                        .map(|ms| fuzz_now().saturating_add(Duration::from_millis(ms.min(60_000))));
                    if let Some(guard) = pool.wait_for_discovery(keys[k_idx].clone(), deadline)
                        && discovery_guards.len() < 16
                    {
                        discovery_guards.push(Box::new(guard));
                    }
                }
                FuzzSchedulerOp::DropDiscovery { idx } => {
                    if !discovery_guards.is_empty() {
                        let i = usize::from(idx) % discovery_guards.len();
                        drop(discovery_guards.swap_remove(i));
                    }
                }
                FuzzSchedulerOp::ListenDeadline { stop } => {
                    if stop {
                        pool.stop_deadline_watch();
                    } else {
                        let (_next, _listener) = pool.listen_for_deadline();
                    }
                }
                FuzzSchedulerOp::CommitH1 { idx } => {
                    if !candidates.is_empty() {
                        let i = usize::from(idx) % candidates.len();
                        candidates[i].0.commit_h1();
                    }
                }
                FuzzSchedulerOp::UnconfirmedDisposal { idx } => {
                    if !completions.is_empty() {
                        let i = usize::from(idx) % completions.len();
                        let id = completions[i].id;
                        let present_and_pending = {
                            let state = pool.0.lock().unwrap_or_else(|e| e.into_inner());
                            state
                                .physical
                                .get(&id)
                                .is_some_and(|r| r.io == super::IoDisposal::Pending)
                        };
                        if present_and_pending {
                            completions[i].report(Disposed::Unconfirmed);
                            unconfirmed_ids.insert(id);
                        }
                    }
                }
                FuzzSchedulerOp::Close => {
                    closed = true;
                    pool.close();
                }
            }

            assert_invariants(&pool, max_connections, max_waiters);
        }

        // Teardown: drop all handles, close pool, dispose all started completions,
        // and verify zero leaked physical slots or waiters (accounting for any
        // intentionally unconfirmed I/O disposals).
        waiters.clear();
        discovery_guards.clear();
        reservations.clear();
        candidates.clear();
        leases.clear();
        pool.close();
        for completion in &completions {
            finish_completion(completion);
        }

        let state = pool.0.lock().unwrap_or_else(|e| e.into_inner());
        let expected_remaining = unconfirmed_ids
            .iter()
            .filter(|id| state.physical.contains_key(id))
            .count();
        assert_eq!(
            state.physical.len(),
            expected_remaining,
            "scheduler retained unexpected physical records after full disposal"
        );
        let total_charged: usize = state.counts.values().map(|usage| usage.total).sum();
        assert_eq!(
            total_charged, expected_remaining,
            "scheduler leaked charged slots after full disposal"
        );
        assert!(
            state.waiters.is_empty(),
            "scheduler retained {} waiters after full teardown",
            state.waiters.len()
        );
        assert!(
            state.discovery.is_empty(),
            "scheduler retained {} discovery waits after full teardown",
            state.discovery.len()
        );
    }

    const NATIVE_ORIGINS: [(bool, &str, u16); 3] = [
        (true, "svc-a.pool.test", 443),
        (false, "svc-b.pool.test", 80),
        (true, "svc-c.pool.test", 443),
    ];

    fn native_origin(idx: u8) -> (Scheme, Authority, PoolOrigin) {
        let (is_https, host, port) = NATIVE_ORIGINS[usize::from(idx) % NATIVE_ORIGINS.len()];
        let scheme = if is_https {
            Scheme::HTTPS
        } else {
            Scheme::HTTP
        };
        let authority_str = format!("{host}:{port}");
        let authority = authority_str
            .parse::<Authority>()
            .unwrap_or_else(|_| Authority::from_static("svc-a.pool.test:443"));
        let origin = PoolOrigin::new(scheme.clone(), &authority);
        (scheme, authority, origin)
    }

    fn protocol_hint_for(idx: u8) -> ProtocolHint {
        match idx % 6 {
            0 => ProtocolHint::Auto,
            1 => ProtocolHint::AutoHttp1,
            2 => ProtocolHint::Http1,
            3 => ProtocolHint::Http2,
            4 => ProtocolHint::H2c,
            _ => ProtocolHint::AdaptiveH2c,
        }
    }

    fn family_for(idx: u8) -> AddressFamily {
        match idx % 5 {
            0 => AddressFamily::Any,
            1 => AddressFamily::PreferIpv4,
            2 => AddressFamily::PreferIpv6,
            3 => AddressFamily::Ipv4Only,
            _ => AddressFamily::Ipv6Only,
        }
    }

    fn member_addrs(port: u16) -> [SocketAddr; 4] {
        [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2)), port),
        ]
    }

    fn native_key(origin_idx: u8, hint_idx: u8) -> PoolKey {
        let (scheme, authority, _) = native_origin(origin_idx);
        PoolKey::with_hint(scheme, authority, protocol_hint_for(hint_idx))
    }

    fn assert_native_invariants(
        pool: &ConnectionPool<BoxBodySend>,
        max_connections: usize,
        max_waiters: usize,
    ) {
        let scheduler = {
            let inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.physical.clone()
        };
        assert_invariants(&scheduler, max_connections, max_waiters);

        let stats = pool.snapshot();
        let sum_connections: usize = stats.hosts.iter().map(|h| h.connections).sum();
        let sum_reusable: usize = stats.hosts.iter().map(|h| h.reusable_connections).sum();
        let sum_in_flight: usize = stats.hosts.iter().map(|h| h.in_flight_requests).sum();
        let sum_draining: usize = stats.hosts.iter().map(|h| h.draining_connections).sum();
        let sum_waiters: usize = stats.hosts.iter().map(|h| h.waiters).sum();

        assert_eq!(stats.connections, sum_connections);
        assert_eq!(stats.reusable_connections, sum_reusable);
        assert_eq!(stats.in_flight_requests, sum_in_flight);
        assert_eq!(stats.draining_connections, sum_draining);
        assert_eq!(stats.waiters, sum_waiters);
        assert!(
            stats.reusable_connections <= stats.connections,
            "reusable {} exceeded connections {}",
            stats.reusable_connections,
            stats.connections
        );
        assert!(
            stats.draining_connections <= stats.connections,
            "draining {} exceeded connections {}",
            stats.draining_connections,
            stats.connections
        );
        if max_waiters > 0 {
            assert!(
                stats.waiters <= max_waiters,
                "snapshot waiters {} exceeded max_waiters {}",
                stats.waiters,
                max_waiters
            );
        }
    }

    pub fn run_native_scheduler_sequence(limits: FuzzNativeLimits, ops: &[FuzzNativeOp]) {
        reset_clock();

        let max_connections = limits
            .max_connections
            .and_then(|c| NonZeroUsize::new(usize::from(c).clamp(1, 6)));
        let max_conn_raw = max_connections.map_or(0, NonZeroUsize::get);
        let max_idle = usize::from(limits.max_idle).min(6);
        let max_waiters = usize::from(limits.max_waiters).clamp(1, 8);
        let expand_to = usize::from(limits.expand_to).clamp(1, 4);
        let stream_limit = NonZeroUsize::new(usize::from(limits.stream_limit).clamp(1, 4));
        let idle_timeout = Duration::from_millis(limits.idle_timeout_ms.clamp(25, 30_000));
        let wait_timeout = limits
            .wait_timeout_ms
            .map(|ms| Duration::from_millis(ms.min(30_000)));

        let mut pool =
            ConnectionPool::<BoxBodySend>::new_with_clock(MonoClock::from_mono_fn(fuzz_now))
                .without_reaper()
                .with_max_idle_per_host(max_idle)
                .with_idle_timeout(idle_timeout)
                .with_max_active_per_host(max_connections)
                .with_max_active_streams_per_connection(stream_limit);
        if let Some(life) = limits.lifetime_ms {
            pool = pool.with_max_lifetime(Duration::from_millis(life.clamp(25, 30_000)));
        }
        let Ok(pool) = pool.with_tcp_wait(wait_timeout, expand_to, max_waiters, |_| {}) else {
            return;
        };

        let scheduler = {
            let inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.physical.clone()
        };

        // Track monotonic generations per (origin_idx, addr_slot).
        let mut generations = [[1u64; 4]; 3];
        let mut active_members: [Vec<Member>; 3] = [Vec::new(), Vec::new(), Vec::new()];

        let mut waiters: Vec<(Acquire<PooledConnection<BoxBodySend>>, PoolKey)> = Vec::new();
        let mut reservations: Vec<(Reservation<PooledConnection<BoxBodySend>>, PoolKey)> =
            Vec::new();
        let mut checked_out: Vec<(PooledConnection<BoxBodySend>, PoolKey)> = Vec::new();
        let mut stream_permits: Vec<ActiveStreamPermit> = Vec::new();
        let mut completions: Vec<Completion<PooledConnection<BoxBodySend>>> = Vec::new();
        let mut recoveries: Vec<Recovery> = Vec::new();
        let mut drivers: Vec<MockDriver> = Vec::new();
        let mut exchange_trackers: Vec<Pin<Box<dyn Future<Output = ()>>>> = Vec::new();
        let mut discovery_guards: Vec<Box<dyn HeldGuard>> = Vec::new();

        let adopt_checked_out = |pool: &ConnectionPool<BoxBodySend>,
                                 mut conn: PooledConnection<BoxBodySend>,
                                 owner: PoolKey| {
            let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            *inner.active.entry(owner.clone()).or_default() += 1;
            conn.pool = inner.this.clone();
            conn.key = Some(owner.clone());
            drop(inner);
            (conn, owner)
        };

        let poll_trackers = |trackers: &mut Vec<Pin<Box<dyn Future<Output = ()>>>>| {
            let mut cx = Context::from_waker(Waker::noop());
            trackers.retain_mut(|fut| fut.as_mut().poll(&mut cx).is_pending());
        };

        for &op in ops.iter().take(64) {
            match op {
                FuzzNativeOp::PublishMembers {
                    origin_idx,
                    addr_mask,
                    bump_gen_mask,
                    until_ms,
                } => {
                    let o_idx = usize::from(origin_idx) % NATIVE_ORIGINS.len();
                    let (_, _, origin) = native_origin(origin_idx);
                    let port = NATIVE_ORIGINS[o_idx].2;
                    let addrs = member_addrs(port);
                    let until = until_ms
                        .map(|ms| fuzz_now().saturating_add(Duration::from_millis(ms.min(30_000))));
                    let mut members = Vec::new();
                    for slot in 0..4usize {
                        if (bump_gen_mask & (1u8 << slot)) != 0 {
                            generations[o_idx][slot] = generations[o_idx][slot].saturating_add(1);
                        }
                        if (addr_mask & (1u8 << slot)) != 0 {
                            members.push(Member {
                                address: addrs[slot],
                                generation: generations[o_idx][slot],
                                sources: FamilyCoverage::default(),
                            });
                        }
                    }
                    pool.member_publisher(&origin)
                        .publish(members.iter().map(|m| (m, until)))
                        .run();
                    active_members[o_idx] = members;
                    poll_trackers(&mut exchange_trackers);
                }
                FuzzNativeOp::AcquireNative {
                    origin_idx,
                    hint_idx,
                    reuse,
                    queue,
                    balanced,
                    family_idx,
                    member_slot,
                    deadline_ms,
                } => {
                    let o_idx = usize::from(origin_idx) % NATIVE_ORIGINS.len();
                    let key = native_key(origin_idx, hint_idx);
                    let deadline = deadline_ms
                        .map(|ms| fuzz_now().saturating_add(Duration::from_millis(ms.min(30_000))));
                    let mut acq = scheduler.acquire_tcp(key.clone(), reuse, deadline, queue);
                    if balanced {
                        let mut recovery_peers = RecoveryPeers::default();
                        if let Some((conn, _)) = checked_out.first() {
                            recovery_peers.record(conn);
                        }
                        acq.balance = Some(Balance {
                            recovery_peers,
                            family: family_for(family_idx),
                            tried: TriedMembers::default(),
                        });
                    } else if let Some(slot) = member_slot
                        && !active_members[o_idx].is_empty()
                    {
                        let m =
                            active_members[o_idx][usize::from(slot) % active_members[o_idx].len()];
                        acq.member = Some(PoolMember::from(&m));
                    }
                    match poll_once(&mut acq) {
                        Poll::Pending => {
                            if waiters.len() < 12 {
                                waiters.push((acq, key));
                            }
                        }
                        Poll::Ready(Ok(Acquired::Dial(res))) => {
                            if let (Some(recovery_id), Some(member)) = (res.recovery, res.member) {
                                recoveries.push(Recovery {
                                    key: key.clone(),
                                    member,
                                    id: recovery_id,
                                });
                            }
                            reservations.push((res, key));
                        }
                        Poll::Ready(Ok(Acquired::Reuse(lease))) => {
                            let (conn, owner) = lease.into_attached();
                            checked_out.push(adopt_checked_out(&pool, conn, owner));
                        }
                        Poll::Ready(Ok(Acquired::Stream(conn, owner))) => {
                            checked_out.push(adopt_checked_out(&pool, conn, owner));
                        }
                        Poll::Ready(Err(_)) => {}
                    }
                }
                FuzzNativeOp::PollWaiter { idx } => {
                    if !waiters.is_empty() {
                        let i = usize::from(idx) % waiters.len();
                        let key = waiters[i].1.clone();
                        match poll_once(&mut waiters[i].0) {
                            Poll::Pending => {}
                            Poll::Ready(res) => {
                                drop(waiters.swap_remove(i));
                                match res {
                                    Ok(Acquired::Dial(r)) => {
                                        if let (Some(recovery_id), Some(member)) =
                                            (r.recovery, r.member)
                                        {
                                            recoveries.push(Recovery {
                                                key: key.clone(),
                                                member,
                                                id: recovery_id,
                                            });
                                        }
                                        reservations.push((r, key));
                                    }
                                    Ok(Acquired::Reuse(lease)) => {
                                        let (conn, owner) = lease.into_attached();
                                        checked_out.push(adopt_checked_out(&pool, conn, owner));
                                    }
                                    Ok(Acquired::Stream(conn, owner)) => {
                                        checked_out.push(adopt_checked_out(&pool, conn, owner));
                                    }
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }
                FuzzNativeOp::DropWaiter { idx } => {
                    if !waiters.is_empty() {
                        let i = usize::from(idx) % waiters.len();
                        drop(waiters.swap_remove(i));
                    }
                }
                FuzzNativeOp::StartAndAttach {
                    res_idx,
                    is_h2,
                    reusable,
                    commit_h1,
                    wrong_addr,
                } => {
                    if !reservations.is_empty() {
                        let i = usize::from(res_idx) % reservations.len();
                        let (res, key) = reservations.swap_remove(i);
                        let member = res.member;
                        let Ok(cand) = res.start() else {
                            continue;
                        };
                        let completion = cand.completion();
                        let phys_id = cand.physical_id();
                        let group = cand.group();
                        completions.push(completion);
                        // Only a negotiating key can choose between H1 and H2. In
                        // particular, an H1-only reservation is already charged as H1.
                        let use_h2 = if key.can_negotiate_h1() {
                            is_h2 && !commit_h1
                        } else {
                            key.allows_tcp_h2()
                        };
                        if commit_h1 && !use_h2 {
                            cand.commit_h1();
                        }
                        let created = fuzz_now();
                        let built = if use_h2 {
                            make_h2_conn(created)
                        } else {
                            make_h1_conn(created)
                        };
                        let Some((mut conn, driver)) = built else {
                            continue;
                        };
                        let fallback_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
                        let mismatch_addr =
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)), 443);
                        conn.remote_addr = Some(if wrong_addr {
                            mismatch_addr
                        } else {
                            member.map_or(fallback_addr, |m| m.address)
                        });
                        conn.task_group = Some(group);
                        if !cand.attach(&mut conn) {
                            drop(conn);
                            let mut d = driver;
                            d.close();
                            continue;
                        }
                        drivers.push(driver);
                        if conn.is_h2_or_h3() {
                            let tracker = pool.track_exchanges(&key, &mut conn, reusable);
                            if let Some(first_permit) = conn.take_active_stream_permit() {
                                stream_permits.push(first_permit);
                            }
                            exchange_trackers.push(Box::pin(tracker));
                            pool.checkin(key.clone(), conn);
                            scheduler.finish_negotiation(&key, phys_id, member, None);
                            poll_trackers(&mut exchange_trackers);
                        } else {
                            let mut effects = Effects::default();
                            let h1_key = key.h1_reuse_key().map_or(key.clone(), |k| k.into_owned());
                            scheduler.attach_h1(phys_id, &h1_key, &mut effects);
                            effects.run();
                            scheduler.finish_negotiation(&key, phys_id, member, conn.remote_addr);
                            checked_out.push(adopt_checked_out(&pool, conn, h1_key));
                        }
                    }
                }
                FuzzNativeOp::DropReservation { idx } => {
                    if !reservations.is_empty() {
                        let i = usize::from(idx) % reservations.len();
                        drop(reservations.swap_remove(i));
                    }
                }
                FuzzNativeOp::CheckoutCache {
                    origin_idx,
                    hint_idx,
                    h1_fallback,
                } => {
                    let key = native_key(origin_idx, hint_idx);
                    let got = if h1_fallback {
                        let auto = native_key(origin_idx, 0);
                        pool.checkout_tcp(&key, TcpReuse::Http1Fallback(&auto))
                    } else {
                        pool.checkout(&key)
                    };
                    if let Some(conn) = got {
                        let owner = conn.key.clone().unwrap_or(key);
                        checked_out.push((conn, owner));
                    }
                }
                FuzzNativeOp::CheckinOrDropConn { idx, action } => {
                    if !checked_out.is_empty() {
                        let i = usize::from(idx) % checked_out.len();
                        match action % 4 {
                            0 => {
                                let (conn, key) = checked_out.swap_remove(i);
                                if conn.is_h1() {
                                    pool.checkin(key, conn);
                                } else {
                                    drop(conn);
                                }
                            }
                            1 => {
                                let (mut conn, _) = checked_out.swap_remove(i);
                                conn.detach_h1_for_upgrade();
                                drop(conn);
                            }
                            2 => {
                                checked_out[i].0.retire_multiplex_transport();
                            }
                            _ => {
                                drop(checked_out.swap_remove(i));
                            }
                        }
                        poll_trackers(&mut exchange_trackers);
                    }
                }
                FuzzNativeOp::DropStreamPermit { idx } => {
                    if !stream_permits.is_empty() {
                        let i = usize::from(idx) % stream_permits.len();
                        drop(stream_permits.swap_remove(i));
                        poll_trackers(&mut exchange_trackers);
                    }
                }
                FuzzNativeOp::ReportFailure {
                    origin_idx,
                    hint_idx,
                    target_idx,
                    by_candidate,
                    identity_failure,
                } => {
                    let o_idx = usize::from(origin_idx) % NATIVE_ORIGINS.len();
                    let key = native_key(origin_idx, hint_idx);
                    let cause = if identity_failure {
                        Failure::Identity
                    } else {
                        Failure::Transport
                    };
                    if by_candidate && !completions.is_empty() {
                        let i = usize::from(target_idx) % completions.len();
                        let id = completions[i].id;
                        scheduler.failed(&key, FailureSource::Candidate(id), Some(id), cause);
                    } else if !active_members[o_idx].is_empty() {
                        let i = usize::from(target_idx) % active_members[o_idx].len();
                        let member = PoolMember::from(&active_members[o_idx][i]);
                        let owner = recoveries
                            .iter()
                            .find(|r| r.member == member && r.key == key)
                            .map(|r| r.id);
                        scheduler.failed(&key, FailureSource::Member(member), owner, cause);
                    }
                    poll_trackers(&mut exchange_trackers);
                }
                FuzzNativeOp::FinishRecovery { idx, won } => {
                    if !recoveries.is_empty() {
                        let i = usize::from(idx) % recoveries.len();
                        let rec = recoveries.swap_remove(i);
                        let winner = won.then_some(rec.member);
                        scheduler.finish_recovery(&rec, winner);
                    }
                }
                FuzzNativeOp::FinishNegotiation {
                    origin_idx,
                    hint_idx,
                    comp_idx,
                    h1_peer,
                } => {
                    if !completions.is_empty() {
                        let key = native_key(origin_idx, hint_idx);
                        let i = usize::from(comp_idx) % completions.len();
                        let id = completions[i].id;
                        let peer = h1_peer
                            .then_some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443));
                        scheduler.finish_negotiation(&key, id, None, peer);
                    }
                }
                FuzzNativeOp::CloseDriver { idx } => {
                    if !drivers.is_empty() {
                        let i = usize::from(idx) % drivers.len();
                        drivers[i].close();
                    }
                }
                FuzzNativeOp::IoDisposed { idx } => {
                    if !completions.is_empty() {
                        let i = usize::from(idx) % completions.len();
                        completions[i].io_disposed();
                    }
                }
                FuzzNativeOp::TasksDisposed { idx } => {
                    if !completions.is_empty() {
                        let i = usize::from(idx) % completions.len();
                        let mut fut = std::pin::pin!(completions[i].tasks_disposed());
                        let _ = fut.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                    }
                }
                FuzzNativeOp::RetireActive { idx } => {
                    if !completions.is_empty() {
                        let i = usize::from(idx) % completions.len();
                        scheduler.retire(completions[i].id);
                        poll_trackers(&mut exchange_trackers);
                    }
                }
                FuzzNativeOp::AdvanceAndReap { advance_ms } => {
                    advance_clock(Duration::from_millis(advance_ms.min(60_000)));
                    let now = fuzz_now();
                    let mut retired = Vec::new();
                    {
                        let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                        ConnectionPool::prune_expired(
                            &mut guard,
                            &pool.inner.counters,
                            &mut retired,
                        );
                    }
                    for entry in retired {
                        entry.dispose();
                    }
                    scheduler.expire(now);
                    scheduler.expire_waiters(now);
                    poll_trackers(&mut exchange_trackers);
                }
                FuzzNativeOp::TakeSpareAndOfferH1 {
                    origin_idx,
                    hint_idx,
                } => {
                    let key = native_key(origin_idx, hint_idx);
                    let mut retired = Vec::new();
                    let mut effects = Effects::default();
                    let spare = {
                        let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                        ConnectionPool::offer_cached_h1(
                            &mut guard,
                            &pool.inner.counters,
                            &key,
                            &mut retired,
                            &mut effects,
                        );
                        ConnectionPool::take_spare(&mut guard, &key, SpareDemand::Queued)
                    };
                    effects.run();
                    for entry in retired {
                        entry.dispose();
                    }
                    if let Some(entry) = spare {
                        entry.dispose();
                    }
                    let (_, _, origin) = native_origin(origin_idx);
                    let _ = scheduler.discovery_activity()(&origin, fuzz_now());
                }
                FuzzNativeOp::WaitForDiscovery {
                    origin_idx,
                    deadline_ms,
                } => {
                    let key = native_key(origin_idx, 0);
                    let deadline = deadline_ms
                        .map(|ms| fuzz_now().saturating_add(Duration::from_millis(ms.min(30_000))));
                    if let Ok(guard) = pool.wait_for_discovery(key, deadline)
                        && discovery_guards.len() < 12
                    {
                        discovery_guards.push(Box::new(guard));
                    }
                }
                FuzzNativeOp::DropDiscovery { idx } => {
                    if !discovery_guards.is_empty() {
                        let i = usize::from(idx) % discovery_guards.len();
                        drop(discovery_guards.swap_remove(i));
                    }
                }
                FuzzNativeOp::DialOrderProbe {
                    origin_idx,
                    hint_idx,
                    family_idx,
                    fresh,
                } => {
                    let o_idx = usize::from(origin_idx) % NATIVE_ORIGINS.len();
                    if let Some(first) = active_members[o_idx].first() {
                        let key = native_key(origin_idx, hint_idx);
                        let balance = Balance {
                            recovery_peers: RecoveryPeers::default(),
                            family: family_for(family_idx),
                            tried: TriedMembers::default(),
                        };
                        let candidates = if fresh {
                            Candidates::Fresh
                        } else {
                            Candidates::All
                        };
                        let mut state = scheduler.lock_state();
                        let (order, _warm) = state.dial_order(
                            &key,
                            PoolMember::from(first),
                            candidates,
                            Some(&balance),
                            |_| true,
                        );
                        assert!(!order.is_empty(), "dial_order must always lead with first");
                        assert_eq!(order[0], PoolMember::from(first));
                        let _ = state.members.is_fallback_dial(
                            &key,
                            PoolMember::from(first),
                            &balance,
                            fuzz_now(),
                        );
                    }
                }
                FuzzNativeOp::IsolationLadder {
                    origin_idx,
                    hint_idx,
                    member_slot,
                    identity_first,
                    steps,
                } => {
                    let o_idx = usize::from(origin_idx) % NATIVE_ORIGINS.len();
                    if !active_members[o_idx].is_empty() {
                        let key = native_key(origin_idx, hint_idx);
                        let m = PoolMember::from(
                            &active_members[o_idx]
                                [usize::from(member_slot) % active_members[o_idx].len()],
                        );
                        let first_cause = if identity_first {
                            Failure::Identity
                        } else {
                            Failure::Transport
                        };
                        // Healthy -> Suspect -> Isolated (or Healthy -> Isolated on Identity).
                        scheduler.failed(&key, FailureSource::Member(m), None, first_cause);
                        scheduler.failed(&key, FailureSource::Member(m), None, Failure::Transport);
                        let owner_id = PhysicalId(9_000 + u64::from(member_slot));
                        let other_id = PhysicalId(9_500 + u64::from(member_slot));
                        for step in 0..usize::from(steps % 6) {
                            let delay = (250u64 << step).min(5_000);
                            advance_clock(Duration::from_millis(delay));
                            let now = fuzz_now();
                            {
                                let mut state = scheduler.lock_state();
                                let _ = state.members.eligibility(&key, m, now);
                                let _ = state.members.setup_window(&key, m, now, None);
                                state.members.start_recovery(&key, m, owner_id, now);
                                let _ = state.members.setup_window(&key, m, now, Some(owner_id));
                                let _ = state.members.setup_window(&key, m, now, Some(other_id));
                            }
                            // Non-owner failure must not extend backoff.
                            scheduler.failed(
                                &key,
                                FailureSource::Member(m),
                                Some(other_id),
                                Failure::Transport,
                            );
                            // Owner failure extends backoff exponentially up to 5s.
                            scheduler.failed(
                                &key,
                                FailureSource::Member(m),
                                Some(owner_id),
                                Failure::Transport,
                            );
                        }
                        {
                            let mut state = scheduler.lock_state();
                            state.members.connected(&key, m);
                        }
                        poll_trackers(&mut exchange_trackers);
                    }
                }
                FuzzNativeOp::CacheDeepOps {
                    origin_idx,
                    hint_idx,
                    op_kind,
                } => {
                    let key = native_key(origin_idx, hint_idx);
                    let mut retired = Vec::new();
                    let mut effects = Effects::default();
                    let mut next_expiry = None;
                    match op_kind % 5 {
                        0 => {
                            let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                            let policy = super::CachePolicy {
                                idle_timeout: inner.idle_timeout,
                                max_lifetime: inner.max_lifetime,
                                max_idle_per_host: inner.max_idle_per_host,
                                max_active_per_host: inner.max_active_per_host,
                            };
                            let mut meta = super::CacheMetadata::new(
                                policy,
                                &pool.inner.counters,
                                &mut inner.san_index,
                            );
                            scheduler.reap_expired(
                                fuzz_now(),
                                &mut meta,
                                &mut next_expiry,
                                &mut retired,
                                &mut effects,
                            );
                        }
                        1 => {
                            if let Some((conn, owner)) = checked_out.first()
                                && let Some(budget) = &conn.exchange_budget
                            {
                                let budget = budget.clone();
                                let phys = conn.physical_id;
                                let mut inner =
                                    pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                                let policy = super::CachePolicy {
                                    idle_timeout: inner.idle_timeout,
                                    max_lifetime: inner.max_lifetime,
                                    max_idle_per_host: inner.max_idle_per_host,
                                    max_active_per_host: inner.max_active_per_host,
                                };
                                let mut meta = super::CacheMetadata::new(
                                    policy,
                                    &pool.inner.counters,
                                    &mut inner.san_index,
                                );
                                if let Some(entry) = scheduler.reconcile_multiplex_cache(
                                    owner,
                                    phys,
                                    &budget,
                                    false,
                                    &mut meta,
                                    &mut next_expiry,
                                    &mut effects,
                                ) {
                                    retired.push(entry);
                                }
                            }
                        }
                        2 => {
                            let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                            let inner = &mut *guard;
                            let _ = scheduler.collect_alias_candidates(
                                &key,
                                &[],
                                false,
                                None,
                                &inner.san_index,
                                &mut inner.rejected_aliases,
                            );
                        }
                        3 => {
                            let spare = {
                                let mut inner =
                                    pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                                ConnectionPool::take_spare(&mut inner, &key, SpareDemand::StaleH3)
                            };
                            if let Some(entry) = spare {
                                retired.push(entry);
                            }
                        }
                        _ => {
                            let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some((conn, owner)) = checked_out.first()
                                && let Some(entry) = scheduler.remove_idle_transport(
                                    owner,
                                    conn,
                                    &mut inner.san_index,
                                )
                            {
                                retired.push(entry);
                            }
                        }
                    }
                    effects.run();
                    for entry in retired {
                        entry.dispose();
                    }
                    poll_trackers(&mut exchange_trackers);
                }
                FuzzNativeOp::TcpHelpersProbe {
                    origin_idx,
                    hint_idx,
                    limit,
                } => {
                    let key = native_key(origin_idx, hint_idx);
                    let _ = scheduler.latest_ticket();
                    if let Some(comp) = completions.last() {
                        scheduler.withdraw_streams(comp.id);
                    }
                    let mut effects = Effects::default();
                    if let Ok(mut dc) = scheduler.begin_tcp(&key, &mut effects) {
                        let _ = dc.member_address();
                        let _ = dc.h1_redial();
                        dc.prepare_direct_h1_redial();
                    }
                    effects.run();
                    // Keep scheduler limits synced with the configured max_connections
                    // so assert_invariants stays consistent.
                    let _ = limit;
                    scheduler.set_idle_limit(max_idle);
                    scheduler.set_idle_timeout(idle_timeout);
                    scheduler.set_max_lifetime(
                        limits
                            .lifetime_ms
                            .map(|ms| Duration::from_millis(ms.clamp(25, 30_000))),
                    );
                    scheduler.set_connection_limit(max_connections);
                    poll_trackers(&mut exchange_trackers);
                }
                FuzzNativeOp::SnapshotInventory => {
                    assert_native_invariants(&pool, max_conn_raw, max_waiters);
                }
            }

            assert_invariants(&scheduler, max_conn_raw, max_waiters);
        }

        // Teardown: drop all waiters, discovery tickets, permits, checked-out conns,
        // reservations, close mock drivers, prune cache, close scheduler, and complete
        // all disposals.
        waiters.clear();
        discovery_guards.clear();
        reservations.clear();
        stream_permits.clear();
        checked_out.clear();
        recoveries.clear();
        for driver in &mut drivers {
            driver.close();
        }
        advance_clock(Duration::from_secs(120));
        let mut retired = Vec::new();
        {
            let mut guard = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            ConnectionPool::prune_expired(&mut guard, &pool.inner.counters, &mut retired);
        }
        for entry in retired {
            entry.dispose();
        }
        scheduler.close();
        poll_trackers(&mut exchange_trackers);
        exchange_trackers.clear();
        for completion in &completions {
            finish_completion(completion);
        }

        let state = scheduler.0.lock().unwrap_or_else(|e| e.into_inner());
        let total_charged: usize = state.counts.values().map(|usage| usage.total).sum();
        assert_eq!(
            total_charged, 0,
            "native scheduler leaked {total_charged} charged slots after teardown"
        );
        assert!(
            state.physical.is_empty(),
            "native scheduler retained {} physical records after teardown",
            state.physical.len()
        );
        assert!(
            state.waiters.is_empty(),
            "native scheduler retained {} waiters after teardown",
            state.waiters.len()
        );
        assert!(
            state.discovery.is_empty(),
            "native scheduler retained {} discovery tickets after teardown",
            state.discovery.len()
        );
        assert!(
            state.cached.is_empty(),
            "native scheduler retained {} cached keys after teardown",
            state.cached.len()
        );
        drop(state);

        let inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            inner.active.is_empty(),
            "native pool leaked active counts after teardown: {:?}",
            inner.active
        );
        assert!(
            inner.san_index.is_empty(),
            "native pool leaked san_index entries after teardown"
        );
        drop(inner);

        let stats = pool.snapshot();
        assert_eq!(stats.connections, 0);
        assert_eq!(stats.reusable_connections, 0);
        assert_eq!(stats.in_flight_requests, 0);
        assert_eq!(stats.waiters, 0);
    }
}

#[cfg(test)]
mod tests;
