//! Shared mode-parameterized dispatch helpers for [`HttpEngineInner`].
//!
//! Keeps pooled send classification, first-byte/upload timeout wrapping,
//! direct/proxy TCP establishment, and fresh connection publishing unified
//! across [`SendMode`] and [`LocalMode`] while preserving auto-`Send` for
//! `SendMode` and `!Send` compatibility for `LocalMode`.

#[cfg(feature = "rustls")]
mod service_binding;

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
#[cfg(all(feature = "http3", feature = "rustls"))]
use http::StatusCode;
use http::uri::Scheme;
use http::{Request, Uri, Version};
use http_body::Body as _;

use crate::body::ObserveRequestBodyMode;
use crate::clock::MonoClock;
use crate::error::AioductError;
use crate::h2c_probe::H2cProbeToken;
#[cfg(all(feature = "http3", feature = "rustls"))]
use crate::http_field::ALT_USED;
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{
    AttemptObserver, ConnectionAcquisitionPhase, ConnectionEstablishmentPhase, PhaseSkipReason,
    PoolLookupResult,
};
use crate::pool::{
    ActiveReservation, DialCandidates, HttpConnection, PoolKey, PooledConnection, ProtocolHint,
    RetryPeers,
};
#[cfg(feature = "rustls")]
use crate::pool::{AliasRoute, TcpAdmission};
use crate::response::{Response, ResponseBody};
use crate::runtime::{RuntimeCompletion, RuntimeLocal, RuntimePoll};
use crate::timeout::{FirstByte, TimeoutBodyMode, UploadProgress};

use super::connect_protocol::ConnectProtocolMode;
use super::connection_lifecycle::{
    ConnectionSource, DispatchOutcome, FinishResponseMode, PooledSendOutcome,
    observe_connection_acquired, observe_transport_retry,
};
use super::direct::DirectRoute;
use super::dispatch_machine::{
    AdaptiveProxyPlan, FreshSendDecision, PooledSendContext, PooledSendDecision, ProxyPlan,
    capture_fresh_replay_head, classify_fresh_send_result, classify_pooled_send_result,
};
use super::h2_peer_settings::H2PeerSettingsRequirement;
use super::proxy_connect::ProxyMode;
#[cfg(all(feature = "http3", feature = "rustls"))]
use super::replay::AltSvcMisdirected;
use super::replay::{RequestReplayPolicy, StaleReplayBudget};
use super::request_replay::ReplayableRequestHead;
use super::{
    AttemptTimeouts, ConnectionDeadline, DispatchDeadline, HttpEngineCore, HttpEngineInner,
};

#[cfg(feature = "rustls")]
pub(super) use service_binding::{
    PooledServiceBindingContext, PooledServiceBindingOutcome, ServiceBindingDispatchState,
    ServiceBindingReacquire, SingleTcpCandidateContext, SingleTcpCandidateOutcome,
};
#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) use service_binding::{
    ServiceBindingDialer, ServiceBindingTierOutcome, ThreeTierOutcome, check_candidate_deadline,
    run_three_tier_service_binding,
};

/// RAII guard for a `LocalMode` H1 exchange: marks `LocalH1Handoff` as awaiting
/// headers on start and resets it to `Idle` (releasing any parked upgrade
/// driver) if the send returns `Err`, is cancelled mid-flight, or panics.
pub(super) struct LocalH1SendGuard(Option<crate::upgrade::LocalH1Handoff>);

impl LocalH1SendGuard {
    #[inline]
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for LocalH1SendGuard {
    fn drop(&mut self) {
        if let Some(handoff) = self.0.take() {
            let _ = handoff.finish_headers(false);
        }
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) struct SavedAltUsed(Vec<http::HeaderValue>);

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn apply_alt_used<B>(
    request: &mut Request<B>,
    key: &PoolKey,
    used_alt_svc: bool,
) -> Option<SavedAltUsed> {
    if !used_alt_svc {
        return None;
    }
    let (host, port) = key.h3_endpoint.as_ref()?;
    let value = crate::alt_svc::format_alt_used_value(host, *port)?;
    let previous: Vec<_> = request
        .headers()
        .get_all(&ALT_USED)
        .iter()
        .cloned()
        .collect();
    request.headers_mut().insert(ALT_USED, value);
    Some(SavedAltUsed(previous))
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn restore_alt_used<B>(request: &mut Request<B>, saved: Option<SavedAltUsed>) {
    let Some(SavedAltUsed(previous)) = saved else {
        return;
    };
    request.headers_mut().remove(&ALT_USED);
    for value in previous {
        request.headers_mut().append(ALT_USED, value);
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
#[derive(Clone, Copy)]
pub(super) struct AltSvcRouteGuard<'a> {
    alt_svc_cache: &'a crate::alt_svc::AltSvcCache,
    proxy: Option<&'a crate::proxy::ProxySettings>,
    proxy_chain: Option<&'a crate::proxy::ProxyChain>,
    original_uri: &'a Uri,
    origin_host: &'a str,
}

#[cfg(all(feature = "http3", feature = "rustls"))]
impl<'a> AltSvcRouteGuard<'a> {
    pub(super) fn new<B>(
        core: &'a HttpEngineCore<B>,
        original_uri: &'a Uri,
        origin_host: &'a str,
    ) -> Self {
        Self {
            alt_svc_cache: &core.alt_svc_cache,
            proxy: core.proxy.as_ref(),
            proxy_chain: core.proxy_chain.as_ref(),
            original_uri,
            origin_host,
        }
    }

    pub(super) fn still_selects(&self, key: &PoolKey, used_alt_svc: bool) -> bool {
        if self.proxy.is_some() || self.proxy_chain.is_some() {
            self.alt_svc_cache
                .still_selects_if(key, used_alt_svc, |host, port| {
                    super::alt_svc_target_is_direct_for(
                        self.proxy,
                        self.proxy_chain,
                        self.original_uri,
                        self.origin_host,
                        host,
                        port,
                    )
                })
        } else {
            self.alt_svc_cache.still_selects(key, used_alt_svc)
        }
    }

    pub(super) fn still_advertises_origin_h3(&self, origin: &crate::pool::PoolOrigin) -> bool {
        self.alt_svc_cache.still_advertises_origin_h3(origin)
    }
}

#[cfg(all(feature = "http3", feature = "rustls"))]
pub(super) fn observe_h3_alt_svc_response<B, RB>(
    core: &HttpEngineCore<B>,
    key: &PoolKey,
    used_alt_svc: bool,
    resp: &mut Response<RB>,
) {
    core.alt_svc_cache
        .observe_h3_response(key, used_alt_svc, resp.status());
    if used_alt_svc && resp.status() == StatusCode::MISDIRECTED_REQUEST {
        resp.extensions_mut().insert(AltSvcMisdirected);
    }
}

#[inline]
fn guard_h3_opening_for_conn<B>(
    conn: &PooledConnection<B>,
    recovery: DispatchDeadline,
    request: &mut Request<B>,
) {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    if conn.is_h3() {
        recovery.guard_h3_opening(request);
    }
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    let _ = (conn, recovery, request);
}

#[cfg(all(feature = "http3", feature = "rustls"))]
type SavedAltUsedSlot = Option<SavedAltUsed>;
#[cfg(not(all(feature = "http3", feature = "rustls")))]
struct SavedAltUsedSlot;

#[inline]
fn apply_alt_used_for_conn<B>(
    conn: &PooledConnection<B>,
    key: &PoolKey,
    h3_advertised: bool,
    request: &mut Request<B>,
) -> SavedAltUsedSlot {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        if conn.is_h3() {
            apply_alt_used(request, key, h3_advertised)
        } else {
            None
        }
    }
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    {
        let _ = (conn, key, h3_advertised, request);
        SavedAltUsedSlot
    }
}

#[inline]
fn restore_alt_used_for_conn<B>(request: &mut Request<B>, saved: SavedAltUsedSlot) {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    restore_alt_used(request, saved);
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    let _ = (request, saved);
}

#[inline]
fn observe_h3_response_for_conn<B, RB>(
    core: &HttpEngineCore<B>,
    conn: &PooledConnection<B>,
    key: &PoolKey,
    h3_advertised: bool,
    resp: &mut Response<RB>,
) {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    if conn.is_h3() {
        observe_h3_alt_svc_response(core, key, h3_advertised, resp);
    }
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    let _ = (core, conn, key, h3_advertised, resp);
}

#[inline]
fn should_measure_tcp_for_conn<B>(core: &HttpEngineCore<B>, conn: &PooledConnection<B>) -> bool {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    {
        core.h3_mode.is_enabled() && !conn.is_h3()
    }
    #[cfg(not(all(feature = "http3", feature = "rustls")))]
    {
        let _ = (core, conn);
        false
    }
}

#[inline]
fn record_pooled_checkout<B: 'static>(
    core: &HttpEngineCore<B>,
    conn: &PooledConnection<B>,
    key: &PoolKey,
    attempt_observer: Option<&AttemptObserver>,
) -> bool {
    let coalesced = conn.is_coalesced_for(key);
    if coalesced {
        core.pool.record_checkout_coalesced_hit();
        if let Some(observer) = attempt_observer
            && observer.acquisition_enabled()
        {
            observer.pool_lookup(PoolLookupResult::Coalesced);
        }
    } else {
        core.pool.record_checkout_hit();
    }
    coalesced
}

#[cfg(feature = "rustls")]
#[allow(clippy::too_many_arguments)]
async fn acquire_alias_inner<R: RuntimeCompletion, B: 'static>(
    core: &HttpEngineCore<B>,
    original_uri: &Uri,
    authority_host: &str,
    authority_port: u16,
    route: AliasRoute<'_>,
    bounded: bool,
    deadline: &mut ConnectionDeadline,
    attempt_observer: Option<&AttemptObserver>,
    resolved: &mut Option<Result<Vec<SocketAddr>, AioductError>>,
) -> Result<Option<TcpAdmission<B>>, AioductError> {
    #[cfg(feature = "http3")]
    let key = route.target;
    let lookup_deadline = *deadline;
    let lookup = async move {
        let mut dns =
            attempt_observer.and_then(|o| o.acquisition_scope(ConnectionAcquisitionPhase::Dns));
        let resolve_deadline = lookup_deadline.acquisition_deadline();
        let answer = lookup_deadline
            .run::<R, _, _>(async {
                #[cfg(feature = "http3")]
                if let Some((host, port)) = &key.h3_endpoint {
                    return core
                        .resolve_h3_authority::<R>(host, *port, resolve_deadline)
                        .await;
                }
                core.resolve_all_authority_on::<R>(authority_host, authority_port, resolve_deadline)
                    .await
            })
            .await;
        if let Some(dns) = &mut dns {
            dns.result(&answer);
        }
        answer
    };
    super::dispatch::alias::acquire::<R, B>(
        core,
        original_uri,
        route,
        bounded,
        deadline,
        attempt_observer,
        lookup,
        resolved,
    )
    .await
}

/// Mode-specific transport hooks shared across pooled, fresh, and HTTP/3
/// dispatch paths.
///
/// Async hooks avoid unnecessary nested RPITIT lifetime bounds so `SendMode`
/// futures remain auto-`Send` while `LocalMode` stays `!Send`-compatible.
pub(super) trait DispatchTransportMode<R: RuntimeCompletion>:
    FinishResponseMode<R> + TimeoutBodyMode + ObserveRequestBodyMode
{
    type SendGuard;

    fn begin_send(conn: &PooledConnection<Self::BoxBody>) -> Self::SendGuard;

    fn finish_send_ok(guard: &mut Self::SendGuard);

    #[cfg(feature = "rustls")]
    type AcquireAliasFuture<'a>: Future<Output = Result<Option<TcpAdmission<Self::BoxBody>>, AioductError>>
        + 'a
    where
        Self: 'a;

    #[cfg(feature = "rustls")]
    #[allow(clippy::too_many_arguments)]
    fn acquire_alias<'a>(
        core: &'a HttpEngineCore<Self::BoxBody>,
        original_uri: &'a Uri,
        authority_host: &'a str,
        authority_port: u16,
        route: AliasRoute<'a>,
        bounded: bool,
        deadline: &'a mut ConnectionDeadline,
        attempt_observer: Option<&'a AttemptObserver>,
        resolved: &'a mut Option<Result<Vec<SocketAddr>, AioductError>>,
    ) -> Self::AcquireAliasFuture<'a>;

    fn publish_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        pooled: PooledConnection<Self::BoxBody>,
        active: &mut ActiveReservation<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) -> PooledConnection<Self::BoxBody>;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn publish_deferred_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        base: PooledConnection<Self::BoxBody>,
        first: &PooledConnection<Self::BoxBody>,
        active: &mut ActiveReservation<Self::BoxBody>,
        can_use_pooled_connection: bool,
    );

    #[cfg(test)]
    fn share_and_spawn_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        pooled: PooledConnection<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) -> PooledConnection<Self::BoxBody>;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn is_shared_h3_endpoint(endpoint: &Self::H3Endpoints) -> bool;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    type ConnectH3Future<'a>: Future<
            Output = Result<
                Option<crate::h3_transport::H3Acquisition<Self::BoxBody>>,
                AioductError,
            >,
        > + 'a
    where
        Self: 'a;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn connect_h3_addrs<'a>(
        endpoints: &'a Self::H3Endpoints,
        dials: &'a mut DialCandidates<PooledConnection<Self::BoxBody>>,
        active: &'a mut ActiveReservation<Self::BoxBody>,
        target: crate::h3_transport::DialTarget<'a, impl Fn() -> bool + Send + Sync + 'a>,
        retain_peer_chain: bool,
        observation: Option<crate::observer::ConnectionObservationOwner>,
        on_quic_complete: impl FnOnce() + Send + 'a,
    ) -> Self::ConnectH3Future<'a>;

    fn send_prepared(
        conn: &mut PooledConnection<Self::BoxBody>,
        request: Request<Self::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        measure_tcp: bool,
        clock: MonoClock,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>>;

    fn try_send_pooled_prepared(
        conn: &mut PooledConnection<Self::BoxBody>,
        request: Request<Self::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        measure_tcp: bool,
        clock: MonoClock,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, PooledSendOutcome<Self::BoxBody>>>;
}

/// Mode-specific Unix domain socket connection hook (`SendMode` only).
pub(super) trait DispatchUnixMode<R: RuntimeCompletion, C>: ExecutionMode {
    #[cfg(unix)]
    type ConnectUnixFuture<'a>: Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>>
        + 'a
    where
        Self: 'a,
        R: 'a,
        C: 'a;

    #[cfg(unix)]
    fn connect_unix_socket<'a>(
        engine: &'a HttpEngineInner<R, C, Self>,
        unix_path: &'a std::path::Path,
        effective_protocol: ProtocolHint,
        dials: DialCandidates<PooledConnection<Self::BoxBody>>,
        observation: Option<crate::observer::ConnectionObservationOwner>,
    ) -> Self::ConnectUnixFuture<'a>;
}

impl<R: RuntimePoll, C: crate::runtime::ConnectorSend> DispatchUnixMode<R, C> for SendMode {
    #[cfg(unix)]
    type ConnectUnixFuture<'a>
        = std::pin::Pin<
        Box<dyn Future<Output = Result<PooledConnection<Self::BoxBody>, AioductError>> + Send + 'a>,
    >
    where
        Self: 'a,
        R: 'a,
        C: 'a;

    #[cfg(unix)]
    fn connect_unix_socket<'a>(
        engine: &'a HttpEngineInner<R, C, Self>,
        unix_path: &'a std::path::Path,
        effective_protocol: ProtocolHint,
        dials: DialCandidates<PooledConnection<Self::BoxBody>>,
        observation: Option<crate::observer::ConnectionObservationOwner>,
    ) -> Self::ConnectUnixFuture<'a> {
        let unix_path = unix_path.to_path_buf();
        Box::pin(async move {
            let (candidate, ticket, observe) = dials.start::<R>().await?;
            R::spawn_send(observe.run());
            #[cfg(any(feature = "tokio", feature = "smol"))]
            {
                use crate::runtime::transport::{UnixTransport, connect_unix};
                let force_h2c =
                    matches!(effective_protocol, ProtocolHint::Http2 | ProtocolHint::H2c);
                let io = connect_unix::<R>(ticket, unix_path).await?;
                let mut conn = match io {
                    #[cfg(feature = "tokio")]
                    UnixTransport::Tokio(stream) => {
                        engine
                            .connect_plaintext_with_hint_observed(
                                stream,
                                force_h2c,
                                observation.clone(),
                                candidate.group(),
                            )
                            .await?
                    }
                    #[cfg(feature = "smol")]
                    UnixTransport::Smol(stream) => {
                        engine
                            .connect_plaintext_with_hint_observed(
                                stream,
                                force_h2c,
                                observation.clone(),
                                candidate.group(),
                            )
                            .await?
                    }
                };
                candidate.attach(&mut conn);
                Ok(conn)
            }
            #[cfg(not(any(feature = "tokio", feature = "smol")))]
            {
                let _ = (engine, unix_path, effective_protocol, observation);
                drop((candidate, ticket));
                Err(AioductError::Unsupported(
                    "Unix socket support requires Tokio or smol".into(),
                ))
            }
        })
    }
}

impl<R: RuntimeLocal, C> DispatchUnixMode<R, C> for LocalMode {
    #[cfg(unix)]
    type ConnectUnixFuture<'a>
        = std::future::Ready<Result<PooledConnection<Self::BoxBody>, AioductError>>
    where
        Self: 'a,
        R: 'a,
        C: 'a;

    #[cfg(unix)]
    fn connect_unix_socket<'a>(
        _engine: &'a HttpEngineInner<R, C, Self>,
        _unix_path: &'a std::path::Path,
        _effective_protocol: ProtocolHint,
        _dials: DialCandidates<PooledConnection<Self::BoxBody>>,
        _observation: Option<crate::observer::ConnectionObservationOwner>,
    ) -> Self::ConnectUnixFuture<'a> {
        std::future::ready(Err(AioductError::Unsupported(
            "Unix domain sockets are unavailable on Local runtimes".into(),
        )))
    }
}

impl<R: RuntimePoll> DispatchTransportMode<R> for SendMode {
    type SendGuard = ();

    #[inline]
    fn begin_send(_conn: &PooledConnection<Self::BoxBody>) -> Self::SendGuard {}

    #[inline]
    fn finish_send_ok(_guard: &mut Self::SendGuard) {}

    #[cfg(feature = "rustls")]
    type AcquireAliasFuture<'a>
        = std::pin::Pin<
        Box<
            dyn Future<Output = Result<Option<TcpAdmission<Self::BoxBody>>, AioductError>>
                + Send
                + 'a,
        >,
    >
    where
        Self: 'a;

    #[cfg(feature = "rustls")]
    fn acquire_alias<'a>(
        core: &'a HttpEngineCore<Self::BoxBody>,
        original_uri: &'a Uri,
        authority_host: &'a str,
        authority_port: u16,
        route: AliasRoute<'a>,
        bounded: bool,
        deadline: &'a mut ConnectionDeadline,
        attempt_observer: Option<&'a AttemptObserver>,
        resolved: &'a mut Option<Result<Vec<SocketAddr>, AioductError>>,
    ) -> Self::AcquireAliasFuture<'a> {
        Box::pin(acquire_alias_inner::<R, Self::BoxBody>(
            core,
            original_uri,
            authority_host,
            authority_port,
            route,
            bounded,
            deadline,
            attempt_observer,
            resolved,
        ))
    }

    #[inline]
    fn publish_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        pooled: PooledConnection<Self::BoxBody>,
        active: &mut ActiveReservation<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) -> PooledConnection<Self::BoxBody> {
        let (first, notify) = core.share_multiplex(key, pooled, can_use_pooled_connection);
        active.established(&first);
        R::spawn_send(notify);
        if can_use_pooled_connection {
            core.pool.ensure_reaper::<R>();
        }
        first
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn publish_deferred_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        mut base: PooledConnection<Self::BoxBody>,
        first: &PooledConnection<Self::BoxBody>,
        active: &mut ActiveReservation<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) {
        let notify = core.pool.watch_exchanges(key, &base);
        if can_use_pooled_connection {
            base.pool = std::sync::Weak::new();
            base.key = None;
            core.checkin_connection(key.clone(), base);
            core.pool.ensure_reaper::<R>();
        } else {
            base.withdraw_unshared_multiplex();
            drop(base);
        }
        active.established(first);
        R::spawn_send(notify);
    }

    #[cfg(test)]
    #[inline]
    fn share_and_spawn_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        pooled: PooledConnection<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) -> PooledConnection<Self::BoxBody> {
        if can_use_pooled_connection {
            core.pool.ensure_reaper::<R>();
        }
        let (first, notify) = core.share_multiplex(key, pooled, can_use_pooled_connection);
        R::spawn_send(notify);
        first
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn is_shared_h3_endpoint(endpoint: &Self::H3Endpoints) -> bool {
        matches!(endpoint, crate::h3_transport::Endpoints::Shared(_))
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    type ConnectH3Future<'a>
        = std::pin::Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Option<crate::h3_transport::H3Acquisition<Self::BoxBody>>,
                        AioductError,
                    >,
                > + Send
                + 'a,
        >,
    >
    where
        Self: 'a;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn connect_h3_addrs<'a>(
        endpoints: &'a Self::H3Endpoints,
        dials: &'a mut DialCandidates<PooledConnection<Self::BoxBody>>,
        active: &'a mut ActiveReservation<Self::BoxBody>,
        target: crate::h3_transport::DialTarget<'a, impl Fn() -> bool + Send + Sync + 'a>,
        retain_peer_chain: bool,
        observation: Option<crate::observer::ConnectionObservationOwner>,
        on_quic_complete: impl FnOnce() + Send + 'a,
    ) -> Self::ConnectH3Future<'a> {
        Box::pin(crate::h3_transport::connect_h3_addrs::<R>(
            endpoints,
            dials,
            active,
            target,
            retain_peer_chain,
            observation,
            on_quic_complete,
        ))
    }

    #[inline]
    fn send_prepared(
        conn: &mut PooledConnection<Self::BoxBody>,
        request: Request<Self::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        measure_tcp: bool,
        clock: MonoClock,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            let fut = HttpEngineCore::send_on_connection_send::<R>(
                conn,
                request,
                original_uri,
                write_timeout,
            );
            crate::alt_svc::RequestTime::measure(measure_tcp, clock, fut)
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        {
            let _ = (write_timeout, measure_tcp, clock);
            HttpEngineCore::send_on_connection::<Self>(conn, request, original_uri)
        }
    }

    #[inline]
    fn try_send_pooled_prepared(
        conn: &mut PooledConnection<Self::BoxBody>,
        request: Request<Self::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        measure_tcp: bool,
        clock: MonoClock,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, PooledSendOutcome<Self::BoxBody>>>
    {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            let fut = HttpEngineCore::try_send_on_pooled_connection_send::<R>(
                conn,
                request,
                original_uri,
                write_timeout,
            );
            crate::alt_svc::RequestTime::measure(measure_tcp, clock, fut)
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        {
            let _ = (write_timeout, measure_tcp, clock);
            HttpEngineCore::try_send_on_pooled_connection::<Self>(conn, request, original_uri)
        }
    }
}

impl<R: RuntimeLocal> DispatchTransportMode<R> for LocalMode {
    type SendGuard = LocalH1SendGuard;

    #[inline]
    fn begin_send(conn: &PooledConnection<Self::BoxBody>) -> Self::SendGuard {
        let handoff = conn.local_h1_handoff.as_ref().map(|handoff| {
            handoff.request_started();
            handoff.clone()
        });
        LocalH1SendGuard(handoff)
    }

    #[inline]
    fn finish_send_ok(guard: &mut Self::SendGuard) {
        guard.disarm();
    }

    #[cfg(feature = "rustls")]
    type AcquireAliasFuture<'a>
        = std::pin::Pin<
        Box<dyn Future<Output = Result<Option<TcpAdmission<Self::BoxBody>>, AioductError>> + 'a>,
    >
    where
        Self: 'a;

    #[cfg(feature = "rustls")]
    fn acquire_alias<'a>(
        core: &'a HttpEngineCore<Self::BoxBody>,
        original_uri: &'a Uri,
        authority_host: &'a str,
        authority_port: u16,
        route: AliasRoute<'a>,
        bounded: bool,
        deadline: &'a mut ConnectionDeadline,
        attempt_observer: Option<&'a AttemptObserver>,
        resolved: &'a mut Option<Result<Vec<SocketAddr>, AioductError>>,
    ) -> Self::AcquireAliasFuture<'a> {
        Box::pin(acquire_alias_inner::<R, Self::BoxBody>(
            core,
            original_uri,
            authority_host,
            authority_port,
            route,
            bounded,
            deadline,
            attempt_observer,
            resolved,
        ))
    }

    #[inline]
    fn publish_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        pooled: PooledConnection<Self::BoxBody>,
        active: &mut ActiveReservation<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) -> PooledConnection<Self::BoxBody> {
        let (first, notify) = core.share_multiplex(key, pooled, can_use_pooled_connection);
        active.established(&first);
        R::spawn_local(notify);
        if can_use_pooled_connection {
            core.pool.ensure_reaper_local::<R>();
        }
        first
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn publish_deferred_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        mut base: PooledConnection<Self::BoxBody>,
        first: &PooledConnection<Self::BoxBody>,
        active: &mut ActiveReservation<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) {
        let notify = core.pool.watch_exchanges(key, &base);
        if can_use_pooled_connection {
            base.pool = std::sync::Weak::new();
            base.key = None;
            core.checkin_connection(key.clone(), base);
            core.pool.ensure_reaper_local::<R>();
        } else {
            base.withdraw_unshared_multiplex();
            drop(base);
        }
        active.established(first);
        R::spawn_local(notify);
    }

    #[cfg(test)]
    #[inline]
    fn share_and_spawn_multiplex(
        core: &HttpEngineCore<Self::BoxBody>,
        key: &PoolKey,
        pooled: PooledConnection<Self::BoxBody>,
        can_use_pooled_connection: bool,
    ) -> PooledConnection<Self::BoxBody> {
        if can_use_pooled_connection {
            core.pool.ensure_reaper_local::<R>();
        }
        let (first, notify) = core.share_multiplex(key, pooled, can_use_pooled_connection);
        R::spawn_local(notify);
        first
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    #[inline]
    fn is_shared_h3_endpoint(endpoint: &Self::H3Endpoints) -> bool {
        matches!(endpoint, crate::h3_transport::LocalEndpoints::Shared(_))
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    type ConnectH3Future<'a>
        = std::pin::Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Option<crate::h3_transport::H3Acquisition<Self::BoxBody>>,
                        AioductError,
                    >,
                > + 'a,
        >,
    >
    where
        Self: 'a;

    #[cfg(all(feature = "http3", feature = "rustls"))]
    fn connect_h3_addrs<'a>(
        endpoints: &'a Self::H3Endpoints,
        dials: &'a mut DialCandidates<PooledConnection<Self::BoxBody>>,
        active: &'a mut ActiveReservation<Self::BoxBody>,
        target: crate::h3_transport::DialTarget<'a, impl Fn() -> bool + Send + Sync + 'a>,
        retain_peer_chain: bool,
        observation: Option<crate::observer::ConnectionObservationOwner>,
        on_quic_complete: impl FnOnce() + Send + 'a,
    ) -> Self::ConnectH3Future<'a> {
        Box::pin(crate::h3_transport::connect_h3_addrs_local::<R>(
            endpoints,
            dials,
            active,
            target,
            retain_peer_chain,
            observation,
            on_quic_complete,
        ))
    }

    #[inline]
    fn send_prepared(
        conn: &mut PooledConnection<Self::BoxBody>,
        request: Request<Self::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        measure_tcp: bool,
        clock: MonoClock,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, AioductError>> {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            let fut = HttpEngineCore::send_on_connection_local::<R>(
                conn,
                request,
                original_uri,
                write_timeout,
            );
            crate::alt_svc::RequestTime::measure(measure_tcp, clock, fut)
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        {
            let _ = (write_timeout, measure_tcp, clock);
            HttpEngineCore::send_on_connection::<Self>(conn, request, original_uri)
        }
    }

    #[inline]
    fn try_send_pooled_prepared(
        conn: &mut PooledConnection<Self::BoxBody>,
        request: Request<Self::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        measure_tcp: bool,
        clock: MonoClock,
    ) -> impl Future<Output = Result<Response<ResponseBody<Self>>, PooledSendOutcome<Self::BoxBody>>>
    {
        #[cfg(all(feature = "http3", feature = "rustls"))]
        {
            let fut = HttpEngineCore::try_send_on_pooled_connection_local::<R>(
                conn,
                request,
                original_uri,
                write_timeout,
            );
            crate::alt_svc::RequestTime::measure(measure_tcp, clock, fut)
        }
        #[cfg(not(all(feature = "http3", feature = "rustls")))]
        {
            let _ = (write_timeout, measure_tcp, clock);
            HttpEngineCore::try_send_on_pooled_connection::<Self>(conn, request, original_uri)
        }
    }
}

/// Inputs for sending on a checked-out pooled connection via
/// [`HttpEngineInner::dispatch_pooled_connection`].
pub(super) struct PooledDispatchContext<'a> {
    pub(super) original_uri: &'a Uri,
    pub(super) host: &'a str,
    pub(super) replay_body: Option<&'a Bytes>,
    pub(super) timeouts: AttemptTimeouts,
    pub(super) connection_deadline: &'a mut ConnectionDeadline,
    pub(super) write_timeout: Option<Duration>,
    pub(super) first_byte_timeout: Option<&'a FirstByte>,
    pub(super) sign_stale_retries: bool,
    pub(super) replay_policy: RequestReplayPolicy,
    pub(super) can_stale_retry: bool,
    pub(super) allow_h3_version_fallback: bool,
    pub(super) h3_advertised: bool,
    pub(super) alt_svc_match_key: Option<&'a PoolKey>,
    pub(super) auto_h1_owner: Option<&'a PoolKey>,
    pub(super) recovery: DispatchDeadline,
    pub(super) attempt_observer: Option<&'a AttemptObserver>,
    pub(super) budget: &'a mut StaleReplayBudget,
    pub(super) retry_peers: Option<&'a mut RetryPeers>,
    pub(super) capture_retry_after_receipt: bool,
    pub(super) capture_cache_request_time: bool,
}

/// Outcome of attempting a single checked-out pooled connection.
#[allow(
    clippy::large_enum_variant,
    reason = "Return completed outcomes without heap allocation on the hot path"
)]
pub(super) enum PooledDispatchStep<M: ExecutionMode> {
    Outcome(DispatchOutcome<M::BoxBody, M>),
    /// The sender withdrew before submission. Other senders remain eligible.
    Reacquire(PoolKey, Request<M::BoxBody>),
    ContinueFresh {
        pool_key: PoolKey,
        request: Request<M::BoxBody>,
        recovery: DispatchDeadline,
        clear_h3_alt_svc: bool,
    },
}

/// Inputs for establishing a fresh direct or proxied TCP connection via
/// [`HttpEngineInner::establish_direct_or_proxy_tcp`].
pub(super) struct EstablishTcpContext<'a> {
    pub(super) direct: &'a DirectRoute<'a>,
    pub(super) proxy_plan: Option<&'a ProxyPlan>,
    pub(super) force_addr: Option<SocketAddr>,
    pub(super) pre_resolved_addrs: Option<Result<Vec<SocketAddr>, AioductError>>,
    pub(super) connection_deadline: ConnectionDeadline,
}

/// Inputs for publishing and sending on a freshly established connection via
/// [`HttpEngineInner::publish_and_send_fresh_connection`].
pub(super) struct FreshSendContext<'a> {
    pub(super) original_uri: &'a Uri,
    pub(super) write_timeout: Option<Duration>,
    pub(super) first_byte_timeout: Option<&'a FirstByte>,
    pub(super) replay_policy: RequestReplayPolicy,
    pub(super) can_use_pooled_connection: bool,
    pub(super) recovery: DispatchDeadline,
    pub(super) attempt_observer: Option<&'a AttemptObserver>,
    pub(super) budget: &'a mut StaleReplayBudget,
    pub(super) retry_peers: Option<&'a mut RetryPeers>,
    pub(super) capture_retry_after_receipt: bool,
    pub(super) capture_cache_request_time: bool,
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    async fn send_on_connection_with_first_byte_timeout(
        &self,
        conn: &mut PooledConnection<M::BoxBody>,
        request: Request<M::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
    ) -> Result<Response<ResponseBody<M>>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let mut send_guard = M::begin_send(conn);
        let clock = self.core.clock.clock_for_runtime::<R>();
        let (request, upload) =
            UploadProgress::prepare_for_mode::<M>(clock, request, conn.version(), write_timeout);
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare_for_mode::<M>(request),
            None => request,
        };
        let measure_tcp = should_measure_tcp_for_conn(&self.core, conn);
        let send = M::send_prepared(
            conn,
            request,
            original_uri,
            write_timeout,
            measure_tcp,
            clock,
        );
        let result = UploadProgress::watch::<R, _, _>(upload, send).await;
        if result.is_ok() {
            M::finish_send_ok(&mut send_guard);
        }
        result
    }

    pub(super) async fn try_send_on_pooled_connection_with_first_byte_timeout(
        &self,
        conn: &mut PooledConnection<M::BoxBody>,
        request: Request<M::BoxBody>,
        original_uri: Uri,
        write_timeout: Option<Duration>,
        first_byte_timeout: Option<&FirstByte>,
    ) -> Result<Response<ResponseBody<M>>, PooledSendOutcome<M::BoxBody>>
    where
        M: DispatchTransportMode<R>,
    {
        let mut send_guard = M::begin_send(conn);
        let clock = self.core.clock.clock_for_runtime::<R>();
        let (request, upload) =
            UploadProgress::prepare_for_mode::<M>(clock, request, conn.version(), write_timeout);
        let request = match first_byte_timeout {
            Some(clock) => clock.prepare_for_mode::<M>(request),
            None => request,
        };
        let measure_tcp = should_measure_tcp_for_conn(&self.core, conn);
        let send = M::try_send_pooled_prepared(
            conn,
            request,
            original_uri,
            write_timeout,
            measure_tcp,
            clock,
        );
        let result = UploadProgress::watch::<R, _, _>(upload, send).await;
        if result.is_ok() {
            M::finish_send_ok(&mut send_guard);
        }
        let should_clear_first_byte = match &result {
            Err(PooledSendOutcome::Failed(_)) => true,
            #[cfg(all(feature = "http3", feature = "rustls"))]
            Err(PooledSendOutcome::ZeroRttRejected) => true,
            _ => false,
        };
        if should_clear_first_byte && let Some(clock) = first_byte_timeout {
            clock.clear();
        }
        result
    }

    pub(super) async fn publish_and_send_fresh_connection(
        &self,
        mut pool_key: PoolKey,
        mut active_reservation: ActiveReservation<M::BoxBody>,
        (mut pooled, pending_h1_probe): (PooledConnection<M::BoxBody>, Option<Box<H2cProbeToken>>),
        request: Request<M::BoxBody>,
        context: FreshSendContext<'_>,
    ) -> Result<DispatchOutcome<M::BoxBody, M>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let FreshSendContext {
            original_uri,
            write_timeout,
            first_byte_timeout,
            replay_policy,
            can_use_pooled_connection,
            recovery,
            attempt_observer,
            budget,
            retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;

        self.core
            .pool
            .attach_tcp(&mut pool_key, &mut pooled, &mut active_reservation);

        // For H2/H3, check in the original connection immediately so concurrent
        // requests can multiplex onto it, and use a clone for this request.
        if pooled.is_h2_or_h3() {
            pooled = M::publish_multiplex(
                &self.core,
                &pool_key,
                pooled,
                &mut active_reservation,
                can_use_pooled_connection,
            );
        } else {
            active_reservation.established(&pooled);
        }

        let req_method = request.method().clone();
        let req_body_empty = request.body().is_end_stream();
        observe_connection_acquired(&pooled, ConnectionSource::Fresh, attempt_observer);
        recovery.check()?;
        budget.sending(&pooled, retry_peers);
        let saved_request = capture_fresh_replay_head(&pooled, &request, budget, replay_policy);
        let sent_at = capture_cache_request_time
            .then(|| self.core.cache.as_ref().map(crate::cache::HttpCache::now))
            .flatten();
        let result = self
            .send_on_connection_with_first_byte_timeout(
                &mut pooled,
                request,
                original_uri.clone(),
                write_timeout,
                first_byte_timeout,
            )
            .await;
        match classify_fresh_send_result(
            &self.core,
            &mut pooled,
            result,
            saved_request,
            pending_h1_probe,
            &mut budget.peers,
        )? {
            FreshSendDecision::Response(resp) => {
                let cache_receipt = sent_at.map(|request_at| crate::cache::CacheReceipt {
                    request_at,
                    received_at: self
                        .core
                        .cache
                        .as_ref()
                        .map_or(request_at, crate::cache::HttpCache::now),
                    received_wall: self.core.wall_now_unix(),
                });
                let mut resp = self
                    .finish_response_with_receipt(
                        pool_key,
                        pooled,
                        resp,
                        &req_method,
                        req_body_empty,
                        super::RetryAfterReceipt::from_bool(capture_retry_after_receipt),
                    )
                    .await;
                if let Some(receipt) = cache_receipt {
                    resp.extensions_mut().insert(receipt);
                }
                Ok(DispatchOutcome::Response(resp))
            }
            FreshSendDecision::RecoverH2(h2_recovery) => {
                Ok(DispatchOutcome::RecoverH2(h2_recovery))
            }
        }
    }
}

fn reacquire_retired_h2<M: ExecutionMode>(
    conn: &PooledConnection<M::BoxBody>,
    connection_deadline: ConnectionDeadline,
    pool_key: PoolKey,
    request: Request<M::BoxBody>,
) -> Result<PooledDispatchStep<M>, AioductError> {
    connection_deadline.check()?;
    // Drop this exchange before re-entering normal FIFO admission.
    // The physical slot stays charged until actual disposal.
    conn.retire_multiplex_transport();
    Ok(PooledDispatchStep::Reacquire(pool_key, request))
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    pub(super) async fn dispatch_pooled_connection(
        &self,
        mut pool_key: PoolKey,
        mut conn: PooledConnection<M::BoxBody>,
        mut request: Request<M::BoxBody>,
        context: PooledDispatchContext<'_>,
    ) -> Result<PooledDispatchStep<M>, AioductError>
    where
        M: DispatchTransportMode<R>,
    {
        let PooledDispatchContext {
            original_uri,
            host,
            replay_body,
            timeouts,
            connection_deadline,
            write_timeout,
            first_byte_timeout,
            sign_stale_retries,
            replay_policy,
            can_stale_retry,
            allow_h3_version_fallback,
            h3_advertised,
            alt_svc_match_key,
            auto_h1_owner,
            recovery,
            attempt_observer,
            budget,
            mut retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;

        let coalesced = record_pooled_checkout(&self.core, &conn, &pool_key, attempt_observer);
        // A writable sender from a prior-knowledge dial is not evidence of a
        // valid peer preface. Check the requesting hint, not the owner's key.
        let adaptive_h2_reuse = pool_key.protocol == ProtocolHint::AdaptiveH2c
            && original_uri.scheme() == Some(&Scheme::HTTP)
            && conn.version() == Version::HTTP_2;
        if adaptive_h2_reuse && let HttpConnection::H2(sender) = &conn.conn {
            // Keep caller `connection_deadline` expiry separate from pooled
            // transport errors (such as H2 keep-alive ping timeout or socket
            // `TimedOut`) so a dead shared connection triggers reacquire
            // rather than aborting the caller as a connect timeout.
            let preface = connection_deadline
                .run::<R, _, _>(async {
                    Ok::<_, AioductError>(sender.control().wait_preface_for_reuse().await)
                })
                .await?;
            if preface.is_err() {
                return reacquire_retired_h2(&conn, *connection_deadline, pool_key, request);
            }
        }
        let saved_request = can_stale_retry.then(|| ReplayableRequestHead::capture(&request));
        let req_method = request.method().clone();
        let req_body_empty = request.body().is_end_stream();
        observe_connection_acquired(&conn, ConnectionSource::Reused, attempt_observer);
        // Close the micro-window across observation callbacks before touching
        // `budget.sending`, `retry_peers`, `FirstByte`, or request headers.
        if adaptive_h2_reuse
            && matches!(&conn.conn, HttpConnection::H2(sender) if !sender.is_ready())
        {
            return reacquire_retired_h2(&conn, *connection_deadline, pool_key, request);
        }
        guard_h3_opening_for_conn(&conn, recovery, &mut request);
        recovery.check()?;
        let saved_alt_used = apply_alt_used_for_conn(
            &conn,
            alt_svc_match_key.unwrap_or(&pool_key),
            h3_advertised,
            &mut request,
        );
        let saved_peers =
            adaptive_h2_reuse.then(|| (budget.peers.clone(), retry_peers.as_deref().cloned()));
        budget.sending(&conn, retry_peers.as_deref_mut());
        let sent_at = capture_cache_request_time
            .then(|| self.core.cache.as_ref().map(crate::cache::HttpCache::now))
            .flatten();
        let mut send_result = self
            .try_send_on_pooled_connection_with_first_byte_timeout(
                &mut conn,
                request,
                original_uri.clone(),
                write_timeout,
                first_byte_timeout,
            )
            .await;
        if let Err(
            PooledSendOutcome::PreSubmitRejected { request, .. }
            | PooledSendOutcome::Recovered { request, .. },
        ) = &mut send_result
        {
            restore_alt_used_for_conn(request, saved_alt_used);
        }
        // Close any remaining micro-window between the readiness check above
        // and synchronous submission: if the connection closed before
        // enqueueing, roll back peer history, clear request-scoped first-byte
        // timer state, and reacquire under the original connection deadline
        // without consuming stale-retry budget.
        let send_result = match send_result {
            Err(PooledSendOutcome::PreSubmitRejected { mut request, .. }) if adaptive_h2_reuse => {
                if let Some((saved_budget_peers, saved_retry_peers)) = saved_peers {
                    budget.peers = saved_budget_peers;
                    if let (Some(target), Some(saved)) = (retry_peers, saved_retry_peers) {
                        *target = saved;
                    }
                }
                if let Some(clock) = first_byte_timeout {
                    clock.clear_request(&mut request);
                }
                return reacquire_retired_h2(&conn, *connection_deadline, pool_key, *request);
            }
            other => other,
        };
        let ctx = PooledSendContext {
            original_uri,
            host,
            pool_key: &pool_key,
            coalesced,
            allow_h3_version_fallback,
            replay_policy,
            timeouts,
            first_byte_timeout,
        };
        let (request, recovery, clear_h3_alt_svc) = match classify_pooled_send_result(
            &self.core,
            &mut conn,
            send_result,
            saved_request,
            budget,
            &ctx,
        )? {
            PooledSendDecision::Response(mut resp) => {
                observe_h3_response_for_conn(
                    &self.core,
                    &conn,
                    alt_svc_match_key.unwrap_or(&pool_key),
                    h3_advertised,
                    &mut resp,
                );
                if let Some(owner) = auto_h1_owner
                    && conn.key.as_ref() == Some(owner)
                {
                    pool_key = owner.clone();
                }
                let cache_receipt = sent_at.map(|request_at| crate::cache::CacheReceipt {
                    request_at,
                    received_at: self
                        .core
                        .cache
                        .as_ref()
                        .map_or(request_at, crate::cache::HttpCache::now),
                    received_wall: self.core.wall_now_unix(),
                });
                let mut resp = self
                    .finish_response_with_receipt(
                        pool_key,
                        conn,
                        resp,
                        &req_method,
                        req_body_empty,
                        super::RetryAfterReceipt::from_bool(capture_retry_after_receipt),
                    )
                    .await;
                if let Some(receipt) = cache_receipt {
                    resp.extensions_mut().insert(receipt);
                }
                return Ok(PooledDispatchStep::Outcome(DispatchOutcome::Response(resp)));
            }
            PooledSendDecision::Retry(prepared) => {
                return Ok(PooledDispatchStep::Outcome(DispatchOutcome::Retry(
                    prepared,
                )));
            }
            PooledSendDecision::RecoverH2(h2_recovery) => {
                return Ok(PooledDispatchStep::Outcome(DispatchOutcome::RecoverH2(
                    h2_recovery,
                )));
            }
            PooledSendDecision::ContinueFresh {
                request,
                recovery,
                clear_h3_alt_svc,
            } => (request, recovery, clear_h3_alt_svc),
            PooledSendDecision::RebuildAndRetry {
                saved_request,
                recovery: next_recovery,
                return_as_retry,
                stale_error,
            } => {
                drop(conn);
                observe_transport_retry(&stale_error, budget.reason(), attempt_observer);
                let rebuilt = self
                    .rebuild_request(
                        *saved_request,
                        replay_body,
                        original_uri,
                        attempt_observer,
                        sign_stale_retries,
                        next_recovery,
                    )
                    .await?;
                if return_as_retry {
                    return Ok(PooledDispatchStep::Outcome(DispatchOutcome::Retry(rebuilt)));
                }
                (rebuilt, next_recovery, false)
            }
        };
        *connection_deadline = timeouts.start_connection_for(recovery);
        Ok(PooledDispatchStep::ContinueFresh {
            pool_key,
            request,
            recovery,
            clear_h3_alt_svc,
        })
    }

    pub(super) async fn establish_direct_or_proxy_tcp(
        &self,
        dials: &mut DialCandidates<PooledConnection<M::BoxBody>>,
        active_reservation: &mut ActiveReservation<M::BoxBody>,
        context: EstablishTcpContext<'_>,
    ) -> Result<(PooledConnection<M::BoxBody>, Option<Box<H2cProbeToken>>), AioductError>
    where
        M: ProxyMode<R, C>
            + ConnectProtocolMode<R, M::Stream>
            + ConnectProtocolMode<R, M::ProxyStream>,
    {
        let EstablishTcpContext {
            direct,
            proxy_plan,
            force_addr,
            pre_resolved_addrs,
            connection_deadline,
        } = context;
        let attempt_observer = direct.observer;

        if let Some(proxy_plan) = proxy_plan {
            return match proxy_plan {
                ProxyPlan::AdaptiveH2c(adaptive) => {
                    let AdaptiveProxyPlan {
                        h2_plan,
                        h1_plan,
                        probe_key,
                    } = adaptive.as_ref();
                    let (conn, token) = self
                        .connect_via_proxy_plan_adaptive_h2c(
                            dials,
                            h2_plan,
                            h1_plan,
                            force_addr,
                            probe_key,
                            attempt_observer,
                            connection_deadline,
                        )
                        .await?;
                    Ok((conn, token.map(Box::new)))
                }
                ProxyPlan::Standard(plan) => {
                    let conn = self
                        .connect_via_proxy_plan(
                            dials,
                            plan,
                            force_addr,
                            H2PeerSettingsRequirement::NotRequired,
                            attempt_observer,
                            connection_deadline,
                        )
                        .await?;
                    Ok((conn, None))
                }
            };
        }

        let host = direct.destination.authority().host();
        let port = direct.destination.effective_port();

        // The initial owner spans DNS, transport and protocol acceptance.
        // An adaptive fallback creates a separate physical owner below.
        let connection_observation = self.begin_connection_observation();
        let establishment = connection_observation
            .as_ref()
            .and_then(|owner| owner.establishment_scope());
        let addrs = if let Some(addr) = force_addr {
            if let Some(observer) = attempt_observer {
                observer.acquisition_skipped(
                    ConnectionAcquisitionPhase::Dns,
                    PhaseSkipReason::BypassedByConfiguration,
                );
            }
            vec![addr]
        } else if let Some(resolved) = pre_resolved_addrs {
            if let Some(establishment) = &establishment {
                establishment.result(&resolved);
            }
            resolved?
        } else {
            if let Some(observation) = connection_observation.as_ref() {
                observation.emit_establishment_phase_started(ConnectionEstablishmentPhase::Dns);
            }
            let mut dns_acquisition = attempt_observer
                .and_then(|observer| observer.acquisition_scope(ConnectionAcquisitionPhase::Dns));
            let lookup = self.core.resolve_all_authority_on::<R>(
                host,
                port,
                connection_deadline.acquisition_deadline(),
            );
            let resolved = connection_deadline.run::<R, _, _>(lookup).await;
            if let Some(acquisition) = &mut dns_acquisition {
                acquisition.result(&resolved);
            }
            let addrs = match resolved {
                Ok(addrs) => addrs,
                Err(error) => {
                    if let Some(establishment) = &establishment {
                        establishment.failed(&error);
                    }
                    return Err(error);
                }
            };
            if let Some(observation) = connection_observation.as_ref() {
                observation.emit_establishment_phase_completed(ConnectionEstablishmentPhase::Dns);
            }
            addrs
        };

        let result = self
            .ordinary_tcp(
                direct,
                dials,
                active_reservation,
                connection_deadline,
                &addrs,
                connection_observation,
            )
            .await;
        if let Some(establishment) = establishment {
            establishment.result(&result);
        }
        result
    }
}

#[cfg(test)]
mod tests;
