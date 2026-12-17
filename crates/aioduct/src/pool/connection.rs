use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use super::scheduler::PoolMember;

/// Per-transport cumulative metrics shared across H2/H3 multiplex clones.
///
/// For H2/H3 connections, every `clone_for_multiplex_with_limit` handle shares
/// the same `ConnectionMetrics` so observer events report transport-cumulative
/// values, not per-clone values. H1 connections also use this type but never
/// share the `Arc` (each H1 handle owns its own).
pub(crate) struct ConnectionMetrics {
    association: std::sync::OnceLock<crate::observer::ConnectionAssociation>,
    pub(crate) observation: Option<crate::observer::ConnectionObservationOwner>,
    local_observation: std::sync::OnceLock<crate::observer::ConnectionAssociation>,
    local_interest: AtomicU32,
    pub(crate) requests_served: AtomicU32,
    pub(crate) bytes_sent: AtomicU64,
    pub(crate) bytes_received: AtomicU64,
}

impl ConnectionMetrics {
    pub(crate) fn record_request(&self, body_size: u64) {
        self.bytes_sent.fetch_add(body_size, Ordering::Relaxed);
        self.requests_served.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn new(observation: Option<crate::observer::ConnectionObservationOwner>) -> Self {
        Self {
            association: std::sync::OnceLock::new(),
            observation,
            local_observation: std::sync::OnceLock::new(),
            local_interest: AtomicU32::new(0),
            requests_served: AtomicU32::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
        }
    }

    pub(crate) fn association(&self) -> crate::observer::ConnectionAssociation {
        *self
            .association
            .get_or_init(crate::observer::ConnectionAssociation::allocate)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_local_observation(
        &self,
        connection: crate::observer::ConnectionAssociation,
        observation: crate::observer::LocalConnectionObservationOwner,
    ) {
        let _ = self.association.set(connection);
        let _ = self.local_observation.set(connection);
        self.local_interest
            .store(observation.interest().bits(), Ordering::Relaxed);
        observation.register(connection);
    }

    fn interested_in(&self, interest: crate::observer::Interest) -> bool {
        self.observation
            .as_ref()
            .is_some_and(|owner| owner.interest().intersects(interest))
            || self.local_interest.load(Ordering::Relaxed) & interest.bits() != 0
    }

    fn emit(&self, event: &crate::observer::ConnectionObservationEvent<'_>) {
        if let Some(owner) = self.observation.as_ref() {
            owner.emit(event);
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(connection) = self.local_observation.get().copied() {
            crate::observer::LocalConnectionObservationOwner::emit_registered(connection, event);
        }
    }

    fn observe_established(&mut self, version: http::Version) {
        if !self.interested_in(
            crate::observer::Interest::CONNECTION_LIFECYCLE
                | crate::observer::Interest::CONNECTION_ESTABLISHMENT,
        ) {
            return;
        }
        let connection = self.association();
        self.emit(&crate::observer::ConnectionObservationEvent::Established {
            connection,
            version,
            at: crate::observer::Instant::now(),
        });
        if let Some(owner) = &self.observation
            && !owner
                .interest()
                .contains(crate::observer::Interest::CONNECTION_LIFECYCLE)
        {
            self.observation.take();
        }
        if let Some(connection) = self.local_observation.get().copied()
            && self.local_interest.load(Ordering::Relaxed)
                & crate::observer::Interest::CONNECTION_LIFECYCLE.bits()
                == 0
        {
            crate::observer::LocalConnectionObservationOwner::unregister(connection);
            self.local_interest.store(0, Ordering::Relaxed);
        }
    }

    pub(crate) fn observe_closed(&self, error: Option<crate::error::AioductError>) {
        if !self.interested_in(crate::observer::Interest::CONNECTION_LIFECYCLE) {
            return;
        }
        if let Some(owner) = self.observation.as_ref() {
            owner.closed(error);
        } else if let Some(connection) = self.local_observation.get().copied() {
            crate::observer::LocalConnectionObservationOwner::close_registered(connection, error);
        }
    }

    pub(crate) fn reserve_eligibility(
        &self,
        reusable: bool,
    ) -> Option<crate::observer::EligibilityChange> {
        if !self.interested_in(crate::observer::Interest::CONNECTION_LIFECYCLE) {
            return None;
        }
        if let Some(owner) = &self.observation {
            owner.reserve_eligibility(reusable)
        } else {
            self.local_observation.get().copied().and_then(|connection| crate::observer::LocalConnectionObservationOwner::reserve_registered_eligibility(connection, reusable))
        }
    }
}

impl Drop for ConnectionMetrics {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(connection) = self.local_observation.get().copied() {
            crate::observer::LocalConnectionObservationOwner::unregister(connection);
        }
    }
}

/// An established HTTP connection at a specific protocol version.
pub(crate) enum HttpConnection<B> {
    /// An HTTP/1.1 connection.
    H1(hyper::client::conn::http1::SendRequest<B>),
    /// An HTTP/2 connection.
    H2(hyper::client::conn::http2::SendRequest<super::H2Body<B>>),
    /// An HTTP/3 connection.
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3(crate::h3_transport::H3Connection),
}

/// A pooled HTTP connection wrapper.
pub(crate) struct PooledConnection<B> {
    pub(crate) conn: HttpConnection<B>,
    /// Identifies the charged native transport across checkin, rekeying and multiplexed clones.
    pub(crate) physical_id: Option<super::PhysicalId>,
    pub(super) member: Option<PoolMember>,
    pub(crate) h1_request_close: bool,
    pub(crate) remote_addr: Option<SocketAddr>,
    pub(crate) tls_info: Option<Arc<crate::tls::TlsInfo>>,
    pub(crate) tls_handshake_duration: Option<Duration>,
    /// Subject Alternative Names from peer cert (for connection coalescing).
    pub(crate) sans: Arc<[String]>,
    #[cfg(feature = "rustls")]
    pub(crate) peer_chain: Option<Arc<[rustls::pki_types::CertificateDer<'static>]>>,
    #[cfg(all(feature = "rustls", feature = "http3"))]
    pub(crate) alternative_service: bool,
    /// Physical reservation time for a managed sender, shared by every clone.
    pub(super) created_at: Instant,
    /// Per-transport cumulative metrics. Shared across H2/H3 multiplex clones
    /// so observer events report transport totals, not per-handle values.
    pub(crate) metrics: Arc<ConnectionMetrics>,
    /// Explicit cancellation of Hyper tasks or the local H3 driver/uploads.
    /// This does not certify disposal of Quinn's protocol core or routes.
    pub(crate) task_group: Option<crate::runtime::task_group::TaskGroup>,
    /// True when this is a cloned handle for H2/H3 multiplexing.
    pub(crate) is_multiplex_clone: bool,
    /// Shared active stream count for H2/H3 multiplex clones.
    active_streams: Option<Arc<AtomicUsize>>,
    multiplex_retired: Arc<AtomicBool>,
    pub(super) exchange_budget: Option<Arc<super::ExchangeBudget>>,
    /// Permit held by an active H2/H3 multiplex clone.
    pub(crate) active_stream_permit: Option<ActiveStreamPermit>,
    /// Coordinates the Local HTTP/1 driver with its outstanding response.
    pub(crate) local_h1_handoff: Option<crate::upgrade::LocalH1Handoff>,
    /// Weak reference to the pool this connection was checked out from.
    pub(crate) pool: Weak<std::sync::Mutex<super::PoolInner<B>>>,
    /// The pool key this connection was checked out under.
    pub(crate) key: Option<super::PoolKey>,
}

pub(crate) enum ActiveStreamPermit {
    Legacy {
        _checkout: LegacyPermit,
    },
    H2(super::h2_exchange::H2Lease),
    #[cfg(all(feature = "http3", feature = "rustls"))]
    H3(Arc<super::H3Lease>),
}

pub(crate) struct LegacyPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for LegacyPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl<B> PooledConnection<B> {
    pub(crate) fn is_coalesced_for(&self, target: &super::PoolKey) -> bool {
        self.key
            .as_ref()
            .is_some_and(|owner| owner.origin != target.origin)
    }

    /// Establishment completes before sharing metadata with the driver/pool.
    /// Drop an establishment-only receiver here without retaining it for reuse.
    pub(crate) fn observe_established(&mut self) {
        let version = self.version();
        Arc::get_mut(&mut self.metrics)
            .unwrap_or_else(|| unreachable!("connection metadata shared before establishment"))
            .observe_established(version);
    }
    /// HTTP version selected by this established transport.
    pub(crate) fn version(&self) -> http::Version {
        match &self.conn {
            HttpConnection::H1(_) => http::Version::HTTP_11,
            HttpConnection::H2(_) => http::Version::HTTP_2,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => http::Version::HTTP_3,
        }
    }

    /// An H1 sender is exclusive. Multiplexed handles can still share their
    /// driver with live responses or tunnels.
    pub(super) fn close_exclusive_h1(&self, physical: &super::scheduler::Scheduler<Self>) {
        if self.is_h1() {
            if let Some(id) = self.physical_id {
                physical.retire(id);
            } else if let Some(group) = &self.task_group {
                group.close();
            }
        }
    }

    /// Withdraw the failed transport from its owner's indexes. Claimed exchanges
    /// keep their leases until they finish, including on a coalesced connection.
    pub(crate) fn retire_multiplex_transport(&self) {
        if self.is_h1() || self.multiplex_retired.swap(true, Ordering::AcqRel) {
            return;
        }
        let removed = self.pool.upgrade().and_then(|pool| {
            let key = self.key.as_ref()?;
            pool.lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove_idle_transport(key, self)
        });
        if let Some(entry) = removed {
            entry.dispose();
        } else if let Some(budget) = &self.exchange_budget {
            // A fresh transport can fail before it was ever available for reuse.
            budget.withdraw();
            budget.close_if_unused();
        }
    }

    /// Wrap an HTTP/1.1 connection.
    #[cfg(test)]
    pub(crate) fn new_h1(sender: hyper::client::conn::http1::SendRequest<B>) -> Self {
        Self::new_h1_with_observation(sender, None, Instant::now())
    }

    pub(crate) fn new_h1_with_observation(
        sender: hyper::client::conn::http1::SendRequest<B>,
        observation: Option<crate::observer::ConnectionObservationOwner>,
        created_at: Instant,
    ) -> Self {
        Self {
            conn: HttpConnection::H1(sender),
            physical_id: None,
            member: None,
            h1_request_close: false,
            remote_addr: None,
            tls_info: None,
            tls_handshake_duration: None,
            sans: Arc::from([]),
            #[cfg(feature = "rustls")]
            peer_chain: None,
            #[cfg(all(feature = "rustls", feature = "http3"))]
            alternative_service: false,
            created_at,
            metrics: Arc::new(ConnectionMetrics::new(observation)),
            task_group: None,
            is_multiplex_clone: false,
            active_streams: None,
            multiplex_retired: Arc::new(AtomicBool::new(false)),
            exchange_budget: None,
            active_stream_permit: None,
            local_h1_handoff: None,
            pool: Weak::new(),
            key: None,
        }
    }

    /// Wrap an HTTP/2 connection.
    #[cfg(test)]
    pub(crate) fn new_h2(
        sender: hyper::client::conn::http2::SendRequest<super::H2Body<B>>,
    ) -> Self {
        Self::new_h2_with_observation(sender, None, Instant::now())
    }

    pub(crate) fn new_h2_with_observation(
        sender: hyper::client::conn::http2::SendRequest<super::H2Body<B>>,
        observation: Option<crate::observer::ConnectionObservationOwner>,
        created_at: Instant,
    ) -> Self {
        Self {
            conn: HttpConnection::H2(sender),
            physical_id: None,
            member: None,
            h1_request_close: false,
            remote_addr: None,
            tls_info: None,
            tls_handshake_duration: None,
            sans: Arc::from([]),
            #[cfg(feature = "rustls")]
            peer_chain: None,
            #[cfg(all(feature = "rustls", feature = "http3"))]
            alternative_service: false,
            created_at,
            metrics: Arc::new(ConnectionMetrics::new(observation)),
            task_group: None,
            is_multiplex_clone: false,
            active_streams: Some(Arc::new(AtomicUsize::new(0))),
            multiplex_retired: Arc::new(AtomicBool::new(false)),
            exchange_budget: None,
            active_stream_permit: None,
            local_h1_handoff: None,
            pool: Weak::new(),
            key: None,
        }
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn new_h3_with_observation(
        sender: crate::h3_transport::H3Connection,
        observation: Option<crate::observer::ConnectionObservationOwner>,
        created_at: Instant,
    ) -> Self {
        Self {
            conn: HttpConnection::H3(sender),
            physical_id: None,
            member: None,
            h1_request_close: false,
            remote_addr: None,
            tls_info: None,
            tls_handshake_duration: None,
            sans: Arc::from([]),
            #[cfg(feature = "rustls")]
            peer_chain: None,
            #[cfg(all(feature = "rustls", feature = "http3"))]
            alternative_service: false,
            created_at,
            metrics: Arc::new(ConnectionMetrics::new(observation)),
            task_group: None,
            is_multiplex_clone: false,
            active_streams: Some(Arc::new(AtomicUsize::new(0))),
            multiplex_retired: Arc::new(AtomicBool::new(false)),
            exchange_budget: None,
            active_stream_permit: None,
            local_h1_handoff: None,
            pool: Weak::new(),
            key: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_created_at(mut self, created_at: Instant) -> Self {
        self.created_at = created_at;
        self
    }

    pub(super) fn lifetime_deadline(&self, lifetime: Option<Duration>) -> Option<Instant> {
        lifetime.and_then(|limit| self.created_at.checked_add(limit))
    }

    /// Returns true if the connection is ready to send a request.
    pub(crate) fn is_ready(&self) -> bool {
        if self.multiplex_retired.load(Ordering::Acquire)
            || self
                .exchange_budget
                .as_ref()
                .is_some_and(|budget| !budget.accepting())
            || self
                .task_group
                .as_ref()
                .is_some_and(|group| group.is_closing())
        {
            return false;
        }
        match &self.conn {
            HttpConnection::H1(s) => s.is_ready(),
            HttpConnection::H2(s) => s.is_ready(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(s) => s.is_ready(),
        }
    }

    /// Returns true if this is an HTTP/1.1 connection.
    pub(crate) fn is_h1(&self) -> bool {
        matches!(&self.conn, HttpConnection::H1(_))
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(crate) fn is_h3(&self) -> bool {
        matches!(&self.conn, HttpConnection::H3(_))
    }

    /// Returns true if this is an HTTP/2 or HTTP/3 multiplexed connection.
    pub(crate) fn is_h2_or_h3(&self) -> bool {
        match &self.conn {
            HttpConnection::H1(_) => false,
            HttpConnection::H2(_) => true,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => true,
        }
    }

    /// Poll H1 readiness or multiplexed local eligibility. Closing/retired
    /// transports return `false`; H2/H3 eligibility does not prove peer stream
    /// credit and does not wait for protocol admission.
    pub(crate) fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        if self.multiplex_retired.load(Ordering::Acquire)
            || self
                .exchange_budget
                .as_ref()
                .is_some_and(|budget| !budget.accepting())
            || self
                .task_group
                .as_ref()
                .is_some_and(|group| group.is_closing())
        {
            return Poll::Ready(false);
        }
        match &mut self.conn {
            HttpConnection::H1(s) => match s.poll_ready(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(true),
                Poll::Ready(Err(_)) => Poll::Ready(false),
                Poll::Pending => Poll::Pending,
            },
            HttpConnection::H2(s) => {
                let _ = s;
                Poll::Ready(true)
            }
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(_) => Poll::Ready(true),
        }
    }

    fn acquire_multiplex_permit(&self, max_active: NonZeroUsize) -> Option<ActiveStreamPermit> {
        if let Some(budget) = &self.exchange_budget {
            return budget.reserve(None).ok();
        }
        let active = self.active_streams.as_ref()?;
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < max_active.get()).then(|| count + 1)
            })
            .ok()?;
        Some(ActiveStreamPermit::Legacy {
            _checkout: LegacyPermit {
                active: active.clone(),
            },
        })
    }

    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn active_multiplex_streams(&self) -> Option<usize> {
        self.active_streams
            .as_ref()
            .map(|active| active.load(Ordering::Acquire))
    }

    /// Record a completed request with the given body size.
    pub(crate) fn record_request(&self, body_size: u64) {
        self.metrics.record_request(body_size);
    }

    /// Record bytes received from the response body.
    pub(crate) fn record_bytes_received(&self, len: u64) {
        self.metrics
            .bytes_received
            .fetch_add(len, Ordering::Relaxed);
    }

    pub(crate) fn take_active_stream_permit(&mut self) -> Option<ActiveStreamPermit> {
        self.active_stream_permit.take()
    }

    /// Return cumulative requests served on this transport.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn requests_served(&self) -> u32 {
        self.metrics.requests_served.load(Ordering::Relaxed)
    }

    /// Return cumulative bytes sent on this transport.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn bytes_sent(&self) -> u64 {
        self.metrics.bytes_sent.load(Ordering::Relaxed)
    }

    /// Return cumulative bytes received on this transport.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn bytes_received(&self) -> u64 {
        self.metrics.bytes_received.load(Ordering::Relaxed)
    }
}

impl<B> PooledConnection<B> {
    /// Relinquish only the HTTP handle count. An upgrade transfers the live
    /// transport to its tunnel even when the response has an empty HTTP body.
    pub(crate) fn detach_h1_for_upgrade(&mut self) {
        if let Some(physical) = self.release_active_handle()
            && let Some(id) = self.physical_id
        {
            physical.detach_h1(id);
        }
    }

    fn release_active_handle(&mut self) -> Option<super::scheduler::Scheduler<Self>> {
        let key = self.key.take()?;
        let pool = self.pool.upgrade()?;
        let mut inner = pool.lock().unwrap_or_else(|error| error.into_inner());
        super::decrement_active(&mut inner, &key);
        self.is_h1().then(|| inner.physical.clone())
    }
}

impl<B> Drop for PooledConnection<B> {
    fn drop(&mut self) {
        if let Some(physical) = self.release_active_handle() {
            self.close_exclusive_h1(&physical);
        }
    }
}

impl<B: 'static> PooledConnection<B> {
    /// Clone the underlying send handle for H2/H3 multiplexing.
    ///
    /// Returns `None` for H1 connections (no multiplexing).
    #[cfg(all(test, feature = "tokio"))]
    pub(crate) fn clone_for_multiplex(&self) -> Option<Self> {
        self.clone_for_multiplex_with_limit(NonZeroUsize::MAX)
    }

    /// Clone the underlying send handle for H2/H3 multiplexing if capacity allows.
    ///
    /// Returns `None` for H1 connections or when the configured active stream
    /// limit for this connection has already been reached.
    pub(crate) fn clone_for_multiplex_with_limit(&self, max_active: NonZeroUsize) -> Option<Self> {
        if self.multiplex_retired.load(Ordering::Acquire)
            || self
                .exchange_budget
                .as_ref()
                .is_some_and(|budget| !budget.accepting())
            || self
                .task_group
                .as_ref()
                .is_some_and(|group| group.is_closing())
        {
            return None;
        }
        let active_stream_permit = self.acquire_multiplex_permit(max_active)?;
        self.clone_multiplex_sender(Some(active_stream_permit))
    }

    pub(crate) fn clone_multiplex_sender(
        &self,
        permit: Option<ActiveStreamPermit>,
    ) -> Option<Self> {
        let conn = match &self.conn {
            HttpConnection::H1(_) => return None,
            HttpConnection::H2(s) => HttpConnection::H2(s.clone()),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            HttpConnection::H3(s) => HttpConnection::H3(s.clone()),
        };
        Some(Self {
            conn,
            physical_id: self.physical_id,
            member: self.member,
            h1_request_close: false,
            remote_addr: self.remote_addr,
            tls_info: self.tls_info.clone(),
            tls_handshake_duration: self.tls_handshake_duration,
            sans: self.sans.clone(),
            #[cfg(feature = "rustls")]
            peer_chain: self.peer_chain.clone(),
            #[cfg(all(feature = "rustls", feature = "http3"))]
            alternative_service: self.alternative_service,
            created_at: self.created_at,
            metrics: Arc::clone(&self.metrics),
            task_group: self.task_group.clone(),
            is_multiplex_clone: true,
            active_streams: self.active_streams.clone(),
            multiplex_retired: self.multiplex_retired.clone(),
            active_stream_permit: permit,
            exchange_budget: self.exchange_budget.clone(),
            local_h1_handoff: None,
            pool: self.pool.clone(),
            key: self.key.clone(),
        })
    }
}

#[cfg(test)]
mod association_tests {
    use super::*;
    #[test]
    fn lazy_association_is_one_value_across_64_threads_and_shared_metadata() {
        let metadata = Arc::new(ConnectionMetrics::new(None));
        assert!(metadata.association.get().is_none());
        let barrier = Arc::new(std::sync::Barrier::new(64));
        let threads: Vec<_> = (0..64)
            .map(|_| {
                let metadata = metadata.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    metadata.association()
                })
            })
            .collect();
        let values: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert!(values.iter().all(|value| *value == metadata.association()));
        assert_ne!(
            metadata.association(),
            ConnectionMetrics::new(None).association()
        );
    }
}
