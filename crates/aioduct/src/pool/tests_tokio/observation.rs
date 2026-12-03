use super::*;
use crate::observer::{
    ConnectionObservation, ConnectionObservationEvent, Interest, NoopRequestObservation, Observer,
    RequestInfo,
};

#[derive(Clone)]
struct Recorder {
    inner: Weak<Mutex<PoolInner<RequestBodySend>>>,
    facts: Arc<Mutex<Vec<(bool, u64)>>>,
}

impl ConnectionObservation for Recorder {
    fn on_connection(&self, event: &ConnectionObservationEvent<'_>) {
        if let ConnectionObservationEvent::PoolEligibilityChanged {
            reusable, revision, ..
        } = event
        {
            let inner = self.inner.upgrade().unwrap();
            assert!(
                inner.try_lock().is_ok(),
                "user callback must run outside pool lock"
            );
            self.facts.lock().unwrap().push((*reusable, *revision));
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            assert!(
                inner.try_lock().is_ok(),
                "user observation Drop must run outside pool lock"
            );
        }
    }
}

struct Provider(Recorder);
impl Observer for Provider {
    type Context = ();
    type Observation = NoopRequestObservation;
    type ConnectionObservation = Recorder;
    fn begin(&self, _: RequestInfo<'_>, _: Option<()>) -> (Interest, Self::Observation) {
        (Interest::EMPTY, NoopRequestObservation)
    }

    fn begin_connection(&self) -> (Interest, Self::ConnectionObservation) {
        (Interest::CONNECTION_LIFECYCLE, self.0.clone())
    }
}

async fn observed(
    pool: &ConnectionPool<RequestBodySend>,
    facts: Arc<Mutex<Vec<(bool, u64)>>>,
) -> PooledConnection<RequestBodySend> {
    let mut connection = make_h1_conn().await;
    let provider = Provider(Recorder {
        inner: Arc::downgrade(&pool.inner),
        facts,
    });
    connection.metrics = Arc::new(super::super::connection::ConnectionMetrics::new(
        crate::observer::ConnectionObservationOwner::send(&provider),
    ));
    connection.observe_established();
    connection
}

#[tokio::test]
async fn reuse_is_not_checkin_or_checkout_and_eviction_is_not_close() {
    let pool = ConnectionPool::new().without_reaper();
    let facts = Arc::new(Mutex::new(Vec::new()));
    let mut connection = observed(&pool, facts.clone()).await;
    assert!(std::future::poll_fn(|cx| connection.poll_ready(cx)).await);
    let k = key("example.com:80");
    pool.checkin(k.clone(), connection);
    let connection = pool.checkout(&k).unwrap();
    pool.checkin(k.clone(), connection);
    assert_eq!(*facts.lock().unwrap(), [(true, 1)]);
    pool.evict(&k);
    assert_eq!(*facts.lock().unwrap(), [(true, 1), (false, 2)]);
}

#[tokio::test]
async fn capacity_checkout_expiry_and_reaper_release_user_objects_outside_lock() {
    for path in 0..3 {
        let pool = ConnectionPool::new()
            .without_reaper()
            .with_max_idle_per_host(1);
        let facts = Arc::new(Mutex::new(Vec::new()));
        let k = key("example.com:80");
        let connection = observed(&pool, facts.clone()).await;
        let group = connection.task_group.clone().unwrap();
        pool.checkin(k.clone(), connection);
        match path {
            0 => {
                pool.checkin(k, make_h1_conn().await);
            }
            1 => {
                pool.inner.lock().unwrap().idle_timeout = Duration::ZERO;
                assert!(pool.checkout(&k).is_none());
            }
            _ => {
                pool.inner.lock().unwrap().idle_timeout = Duration::ZERO;
                let mut retired = Vec::new();
                let mut inner = pool.inner.lock().unwrap();
                ConnectionPool::prune_expired(&mut inner, &pool.counters, &mut retired);
                drop(inner);
                for entry in retired {
                    entry.dispose();
                }
            }
        }
        assert_eq!(*facts.lock().unwrap(), [(true, 1), (false, 2)]);
        assert!(group.is_closing());
    }
}

#[tokio::test]
async fn connection_which_was_never_reusable_has_no_eligibility_change() {
    let pool = ConnectionPool::new()
        .without_reaper()
        .with_max_idle_per_host(0);
    let facts = Arc::new(Mutex::new(Vec::new()));
    let connection = observed(&pool, facts.clone()).await;
    let group = connection.task_group.clone().unwrap();
    pool.checkin(key("example.com:80"), connection);
    assert!(facts.lock().unwrap().is_empty());
    assert!(group.is_closing());
}

#[tokio::test]
async fn retiring_one_sender_preserves_other_transports_and_their_observers() {
    let pool = ConnectionPool::new().without_reaper();
    let k = key("example.com:80");
    let a = Arc::new(Mutex::new(Vec::new()));
    let b = Arc::new(Mutex::new(Vec::new()));
    let h1 = make_h1_conn().await;
    let h1_group = h1.task_group.clone().unwrap();
    pool.checkin(k.clone(), h1);
    for facts in [a.clone(), b.clone()] {
        let mut connection = super::make_h2_conn().await;
        let provider = Provider(Recorder {
            inner: Arc::downgrade(&pool.inner),
            facts,
        });
        connection.metrics = Arc::new(super::super::connection::ConnectionMetrics::new(
            crate::observer::ConnectionObservationOwner::send(&provider),
        ));
        connection.sans = vec!["shared.example".into()].into();
        connection.observe_established();
        pool.checkin(k.clone(), connection);
    }
    let acquired = pool.checkout(&k).unwrap();
    let sibling = pool.checkout(&k).unwrap();
    assert_eq!(
        pool.inner
            .lock()
            .unwrap()
            .active
            .get(&k)
            .copied()
            .unwrap_or(0),
        2
    );
    acquired.retire_multiplex_transport();
    acquired.retire_multiplex_transport();
    drop(acquired);
    assert_eq!(
        pool.inner
            .lock()
            .unwrap()
            .active
            .get(&k)
            .copied()
            .unwrap_or(0),
        1
    );
    assert_eq!(*a.lock().unwrap(), [(true, 1)]);
    assert_eq!(*b.lock().unwrap(), [(true, 1), (false, 2)]);
    assert!(!h1_group.is_closing());
    assert_eq!(
        pool.inner.lock().unwrap().san_index["shared.example"][&k],
        1
    );
    assert!(pool.checkout(&k).is_some_and(|conn| conn.is_h2_or_h3()));
    let mut replacement = make_h1_conn().await;
    assert!(std::future::poll_fn(|cx| replacement.poll_ready(cx)).await);
    pool.checkin(k.clone(), replacement);
    sibling.retire_multiplex_transport();
    drop(sibling);
    assert_eq!(
        pool.inner
            .lock()
            .unwrap()
            .active
            .get(&k)
            .copied()
            .unwrap_or(0),
        0
    );
    assert!(
        pool.checkout(&k).is_some(),
        "a late retirement evicted the replacement"
    );
}
