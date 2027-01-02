//! Thin internal fuzz facade for `HttpEngineInner` H1 lifecycle and pooling.
//!
//! Keeps [`HttpEngineInner`], [`ConnectionPool`], and [`PoolKey`]
//! crate-private behind opaque wrappers.

use bytes::Bytes;
use http::header::HeaderMap;
use http::uri::{Authority, Scheme};
use http::{Method, StatusCode, Uri};
use http_body::Body;

use super::conn_fuzz_shim::{FuzzLocalConn, FuzzWireResponse};
use super::mock_io_fuzz_shim::FuzzSendConn;
use super::{LocalH1Returns, SendH1Returns};
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::client::HttpEngineInner;
use crate::client::replay_fuzz_shim::build_empty_core;
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::mode::{LocalMode, SendMode};
use crate::observer::TimingPrecision;
use crate::pool::{ConnectionPool, PoolKey};
use crate::response::{Response, ResponseBody};
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};

const LIFECYCLE_ENTROPY_SEED: u64 = 0xC044_11FE_0000_0001;

/// Metadata for constructing a synthetic response passed to `finish_response`.
pub struct FuzzFinishHead<'a> {
    /// Pool key authority host (e.g. `"example.com:80"`).
    pub host: &'a str,
    /// HTTP status code.
    pub status: StatusCode,
    /// Response headers.
    pub headers: &'a HeaderMap,
    /// Associated request method.
    pub method: &'a Method,
    /// Whether `H1Body` should wait for sender readiness on EOF.
    pub wait_for_ready_on_eof: bool,
}

/// Opaque wrapper around a `SendMode` `HttpEngineInner`.
pub struct FuzzSendEngine<R: RuntimeCompletion<Mode = SendMode> + RuntimePoll>(
    HttpEngineInner<R, (), SendMode>,
);

impl<R: RuntimeCompletion<Mode = SendMode> + RuntimePoll> FuzzSendEngine<R> {
    /// Create a minimal `SendMode` engine with optional `no_connection_reuse`.
    pub fn new(no_reuse: bool) -> Self {
        Self(HttpEngineInner {
            core: build_empty_core::<R, _>(no_reuse, true, LIFECYCLE_ENTROPY_SEED),
            discovery: None,
            h1_returns: SendH1Returns::default(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_endpoint: None,
            connector: (),
            connection_observer: None,
            timing_precision: TimingPrecision::Coarse,
            #[cfg(feature = "tower")]
            tower_connector: None,
            _phantom: std::marker::PhantomData,
        })
    }

    /// Return the current timestamp from the engine pool's clock.
    pub fn pool_now(&self) -> MonoTime {
        self.0.core.pool.now()
    }

    /// Wrap a scripted response body via `HttpEngineInner::finish_response`.
    pub async fn finish_custom_response<B>(
        &self,
        conn: FuzzSendConn,
        head: FuzzFinishHead<'_>,
        body: B,
    ) -> Option<ResponseBody<SendMode>>
    where
        B: Body<Data = Bytes, Error = AioductError> + Send + 'static,
    {
        let key = http_pool_key(head.host)?;
        let uri = "http://example.com/test".parse::<Uri>().ok()?;
        let boxed: BoxBodySend = crate::body::box_send_body(body);
        let mut builder = http::Response::builder().status(head.status);
        for (k, v) in head.headers {
            builder = builder.header(k, v);
        }
        let raw = builder
            .body(ResponseBody::<SendMode>::from_boxed(boxed))
            .ok()?;
        let resp = Response::new(raw, uri);
        Some(
            self.0
                .finish_response(key, conn.0, resp, head.method, head.wait_for_ready_on_eof)
                .await
                .into_body(),
        )
    }

    /// Wrap a real Hyper `Incoming` wire response via `finish_response`.
    pub async fn finish_wire_response(
        &self,
        conn: FuzzSendConn,
        host: &str,
        wire: FuzzWireResponse,
        method: &Method,
        wait_for_ready_on_eof: bool,
    ) -> Option<ResponseBody<SendMode>> {
        let key = http_pool_key(host)?;
        Some(
            self.0
                .finish_response(key, conn.0, wire.0, method, wait_for_ready_on_eof)
                .await
                .into_body(),
        )
    }

    /// Try checking out a pooled connection for `host`, drop it, and return whether it existed.
    pub fn checkout_and_drop(&self, host: &str) -> bool {
        let Some(key) = http_pool_key(host) else {
            return false;
        };
        let hit = self.0.core.pool.checkout(&key);
        let found = hit.is_some();
        drop(hit);
        found
    }

    /// Assert that all pool counters are zero.
    pub fn assert_pool_empty(&self, context: &str) {
        assert_pool_empty(&self.0.core.pool, context);
    }

    /// Run `share_multiplex`, optionally check in a clone, and return `is_multiplex_clone`.
    pub fn share_multiplex_and_checkin(&self, host: &str, conn: FuzzSendConn, reuse: bool) -> bool {
        let Some(key) = http_pool_key(host) else {
            return false;
        };
        let (first, _notify) = self.0.core.share_multiplex(&key, conn.0, reuse);
        let is_clone = first.is_multiplex_clone;
        if reuse {
            self.0.core.checkin_connection(key, first);
        } else {
            drop(first);
        }
        is_clone
    }
}

/// Opaque wrapper around a `LocalMode` `HttpEngineInner`.
pub struct FuzzLocalEngine<R: RuntimeCompletion<Mode = LocalMode> + RuntimeLocal>(
    HttpEngineInner<R, (), LocalMode>,
);

impl<R: RuntimeCompletion<Mode = LocalMode> + RuntimeLocal> FuzzLocalEngine<R> {
    /// Create a minimal `LocalMode` engine with optional `no_connection_reuse`.
    pub fn new(no_reuse: bool) -> Self {
        Self(HttpEngineInner {
            core: build_empty_core::<R, _>(no_reuse, true, LIFECYCLE_ENTROPY_SEED),
            discovery: None,
            h1_returns: LocalH1Returns::default(),
            #[cfg(all(feature = "http3", feature = "rustls"))]
            h3_endpoint: None,
            connector: (),
            connection_observer: None,
            timing_precision: TimingPrecision::Coarse,
            #[cfg(feature = "tower")]
            tower_connector: None,
            _phantom: std::marker::PhantomData,
        })
    }

    /// Return the current timestamp from the engine pool's clock.
    pub fn pool_now(&self) -> MonoTime {
        self.0.core.pool.now()
    }

    /// Wrap a scripted response body via `HttpEngineInner::finish_response`.
    pub async fn finish_custom_response<B>(
        &self,
        conn: FuzzLocalConn,
        head: FuzzFinishHead<'_>,
        body: B,
    ) -> Option<ResponseBody<LocalMode>>
    where
        B: Body<Data = Bytes, Error = AioductError> + 'static,
    {
        let key = http_pool_key(head.host)?;
        let uri = "http://example.com/test".parse::<Uri>().ok()?;
        let boxed: BoxBodyLocal = Box::pin(body);
        let mut builder = http::Response::builder().status(head.status);
        for (k, v) in head.headers {
            builder = builder.header(k, v);
        }
        let raw = builder
            .body(ResponseBody::<LocalMode>::from_boxed(boxed))
            .ok()?;
        let resp = Response::new(raw, uri);
        Some(
            self.0
                .finish_response(key, conn.0, resp, head.method, head.wait_for_ready_on_eof)
                .await
                .into_body(),
        )
    }

    /// Try checking out a pooled connection for `host`, drop it, and return whether it existed.
    pub fn checkout_and_drop(&self, host: &str) -> bool {
        let Some(key) = http_pool_key(host) else {
            return false;
        };
        let hit = self.0.core.pool.checkout(&key);
        let found = hit.is_some();
        drop(hit);
        found
    }

    /// Assert that all pool counters are zero.
    pub fn assert_pool_empty(&self, context: &str) {
        assert_pool_empty(&self.0.core.pool, context);
    }
}

fn http_pool_key(host: &str) -> Option<PoolKey> {
    Some(PoolKey::new(Scheme::HTTP, host.parse::<Authority>().ok()?))
}

fn assert_pool_empty<B: 'static>(pool: &ConnectionPool<B>, context: &str) {
    let s = pool.snapshot();
    assert_eq!(s.connections, 0, "{context}: leaked connections");
    assert_eq!(s.reusable_connections, 0, "{context}: leaked reusable");
    assert_eq!(s.in_flight_requests, 0, "{context}: leaked in_flight");
    assert_eq!(s.draining_connections, 0, "{context}: leaked draining");
    assert_eq!(s.waiters, 0, "{context}: leaked waiters");
}
