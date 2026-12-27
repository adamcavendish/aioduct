use http::Request;

use crate::body::BoxBodyLocal;
use crate::error::AioductError;
use crate::mode::LocalMode;
use crate::observer::Observer;
use crate::pool::TcpAdmission;
use crate::runtime::{ConnectorLocal, RuntimeLocal};

use super::connection_lifecycle::{
    DispatchOutcome, observe_pool_lookup_result, observe_pool_lookup_start,
};
use super::direct::{BalancedConnection, DirectRoute};
use super::dispatch_common::{
    EstablishTcpContext, FreshSendContext, PooledDispatchContext, PooledDispatchStep,
};
#[cfg(feature = "rustls")]
use super::dispatch_common::{
    ServiceBindingDispatchState, TcpServiceBindingDispatchContext, TcpServiceBindingOutcome,
};
use super::dispatch_machine::{DispatchMode, DispatchRouteInput, DispatchRoutePlan};
use super::execute_driver::DispatchRequestContext;
#[cfg(feature = "rustls")]
use super::resolve::ServiceBindingLookupOutcome;
#[cfg(feature = "rustls")]
use super::service_binding::{Http3Mode, client_alpn_support, plan_https_candidates};
use super::{FreshConnectionRequired, HttpEngineLocal};

// ── Local path (RuntimeLocal + ConnectorLocal) ────────────────────────────────────

impl<R: RuntimeLocal, C: ConnectorLocal + Clone, O: Observer> HttpEngineLocal<R, C, O> {
    pub(super) async fn dispatch_request(
        &self,
        mut request: Request<BoxBodyLocal>,
        context: DispatchRequestContext<'_>,
    ) -> Result<DispatchOutcome<BoxBodyLocal, LocalMode>, AioductError> {
        let DispatchRequestContext {
            original_uri,
            protocol_hint,
            replay_body,
            timeouts,
            write_timeout,
            first_byte_timeout,
            force_addr,
            sign_stale_retries,
            body_replayability,
            attempt_observer,
            budget,
            mut retry_peers,
            capture_retry_after_receipt,
            capture_cache_request_time,
        } = context;
        let fresh_connection_required = request
            .extensions()
            .get::<FreshConnectionRequired>()
            .is_some();
        let plan = DispatchRoutePlan::resolve(
            &self.core,
            DispatchRouteInput {
                original_uri,
                request_method: request.method(),
                request_version: request.version(),
                fresh_connection_required,
                has_rejected_alias: false,
                protocol_hint,
                force_addr,
                body_replayability,
                budget,
                timeouts,
                first_byte_timeout,
                mode: DispatchMode::Local,
            },
        )?;

        #[cfg(feature = "rustls")]
        let is_https = plan.is_https();
        let DispatchRoutePlan {
            mut recovery,
            destination,
            is_proxied,
            balanced,
            effective_protocol,
            h2c_probe_key,
            proxy_plan,
            mut pool_key,
            replay_policy,
            can_stale_retry,
            can_use_pooled_connection,
            ..
        } = plan;
        #[cfg(not(feature = "rustls"))]
        let _ = (is_proxied, effective_protocol);
        let authority = destination.authority();

        let direct = DirectRoute {
            uri: original_uri,
            destination: &destination,
            probe_key: h2c_probe_key.as_deref(),
            auto_h1_owner: None,
            observer: attempt_observer,
        };
        let mut connection_deadline = timeouts.start_connection_for(recovery);
        let mut fresh_after_pooled_recovery = false;
        #[cfg(feature = "rustls")]
        let mut pool_miss_recorded = false;
        #[cfg(not(feature = "rustls"))]
        let pool_miss_recorded = false;
        #[cfg(feature = "rustls")]
        let mut pool_lookup_observed = false;
        #[cfg(not(feature = "rustls"))]
        let pool_lookup_observed = false;

        #[cfg(feature = "rustls")]
        if self.core.is_https_service_binding_eligible(
            is_https,
            is_proxied,
            balanced,
            force_addr,
            authority.host(),
        ) {
            let origin_port = destination.effective_port();
            let sb_answer = match self
                .core
                .resolve_https_service_binding::<R>(
                    authority.host(),
                    origin_port,
                    connection_deadline,
                    attempt_observer,
                )
                .await?
            {
                ServiceBindingLookupOutcome::Answer(answer) => Some(answer),
                ServiceBindingLookupOutcome::None => None,
                ServiceBindingLookupOutcome::ConnectTimeoutFallbackEligible => {
                    return Err(AioductError::ConnectTimeout);
                }
            };
            if let Some(sb_answer) = sb_answer {
                let alpn_support = client_alpn_support(
                    effective_protocol,
                    Http3Mode::Disabled,
                    self.core.tls_alpn_protocols(),
                );
                let sb_candidates = plan_https_candidates(
                    &sb_answer,
                    origin_port,
                    alpn_support,
                    /* alias_prefers_quic */ false,
                );
                if !sb_candidates.is_empty() {
                    let mut sb_state =
                        ServiceBindingDispatchState::new(connection_deadline, recovery);
                    let outcome = Box::pin(self.dispatch_tcp_service_binding_candidates(
                        request,
                        &sb_answer,
                        &sb_candidates,
                        &mut sb_state,
                        TcpServiceBindingDispatchContext {
                            base_pool_key: &pool_key,
                            direct: &direct,
                            can_use_pooled_connection,
                            can_stale_retry,
                            replay_policy,
                            original_uri,
                            replay_body,
                            timeouts,
                            write_timeout,
                            first_byte_timeout,
                            sign_stale_retries,
                            attempt_observer,
                            budget,
                            retry_peers: retry_peers.as_deref_mut(),
                            capture_retry_after_receipt,
                            capture_cache_request_time,
                        },
                    ))
                    .await?;
                    connection_deadline = sb_state.connection_deadline;
                    recovery = sb_state.recovery;
                    fresh_after_pooled_recovery = sb_state.fresh_after_pooled_recovery;
                    pool_miss_recorded = sb_state.pool_miss_recorded;
                    pool_lookup_observed = sb_state.pool_lookup_observed;
                    match outcome {
                        TcpServiceBindingOutcome::Done(outcome) => return Ok(*outcome),
                        TcpServiceBindingOutcome::FallbackToOrdinary(next_request) => {
                            request = next_request;
                        }
                    }
                }
            }
        }

        let initial_reuse = can_use_pooled_connection && !fresh_after_pooled_recovery;
        let mut pooled_connection = if balanced {
            None
        } else {
            let observe_lookup = !pool_lookup_observed;
            if observe_lookup {
                observe_pool_lookup_start(initial_reuse, attempt_observer);
            }
            let pooled_connection = initial_reuse
                .then(|| self.core.pool.checkout(&pool_key))
                .flatten();
            if observe_lookup {
                observe_pool_lookup_result(
                    initial_reuse,
                    pooled_connection.is_some(),
                    attempt_observer,
                );
            }
            pooled_connection
        };

        let admit_tcp = self.core.pool.h1_wait_enabled(&pool_key) || pool_key.allows_tcp_h2();
        let mut admitted_dial = None;
        // Keep discovery active until the sender has been published or consumed.
        let mut _activity;
        let balanced_fresh = loop {
            let reuse = can_use_pooled_connection && !fresh_after_pooled_recovery;
            let conn = if balanced {
                let (activity, connection) = self
                    .balanced_tcp(
                        &direct,
                        &pool_key,
                        reuse,
                        connection_deadline,
                        &budget.peers,
                        |deadline| self.discover(original_uri, deadline),
                    )
                    .await?;
                _activity = activity;
                match connection {
                    BalancedConnection::Fresh(connected, active) => {
                        break Some((connected, active));
                    }
                    BalancedConnection::Reuse(conn) => conn,
                }
            } else if let Some(conn) = pooled_connection.take() {
                conn
            } else if admit_tcp {
                match self
                    .core
                    .pool
                    .acquire_tcp::<R>(&pool_key, reuse, &mut connection_deadline, attempt_observer)
                    .await?
                {
                    TcpAdmission::Reuse(conn) => conn,
                    TcpAdmission::Dial(dials, active) => {
                        admitted_dial = Some((dials, *active));
                        break None;
                    }
                }
            } else {
                break None;
            };

            match self
                .dispatch_pooled_connection(
                    pool_key,
                    conn,
                    request,
                    PooledDispatchContext {
                        original_uri,
                        host: authority.host(),
                        replay_body,
                        timeouts,
                        connection_deadline: &mut connection_deadline,
                        write_timeout,
                        first_byte_timeout,
                        sign_stale_retries,
                        replay_policy,
                        can_stale_retry,
                        allow_h3_version_fallback: false,
                        h3_advertised: false,
                        alt_svc_match_key: None,
                        auto_h1_owner: None,
                        recovery,
                        attempt_observer,
                        budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
                        capture_cache_request_time,
                    },
                )
                .await?
            {
                PooledDispatchStep::Outcome(outcome) => return Ok(outcome),
                PooledDispatchStep::Reacquire(key, unsent) => {
                    (pool_key, request) = (key, unsent);
                    continue;
                }
                PooledDispatchStep::ContinueFresh {
                    pool_key: next_pool_key,
                    request: next_request,
                    recovery: next_recovery,
                    ..
                } => {
                    pool_key = next_pool_key;
                    request = next_request;
                    recovery = next_recovery;
                }
            }
            fresh_after_pooled_recovery = true;
            if !balanced {
                break None;
            }
        };

        let mut active_reservation;
        let established = if let Some((connected, active)) = balanced_fresh {
            if !pool_miss_recorded {
                self.core.pool.record_checkout_miss();
            }
            active_reservation = *active;
            connected
        } else {
            let (mut dials, active) = match admitted_dial {
                Some(dial) => dial,
                None if admit_tcp => {
                    self.core
                        .pool
                        .acquire_fresh_dial::<R>(
                            &pool_key,
                            &mut connection_deadline,
                            attempt_observer,
                        )
                        .await?
                }
                None => self.core.pool.reserve_tcp(&pool_key)?,
            };
            active_reservation = active;
            connection_deadline.check()?;

            if !pool_miss_recorded {
                self.core.pool.record_checkout_miss();
            }

            self.establish_direct_or_proxy_tcp(
                &mut dials,
                &mut active_reservation,
                EstablishTcpContext {
                    direct: &direct,
                    proxy_plan: proxy_plan.as_ref(),
                    force_addr,
                    pre_resolved_addrs: None,
                    connection_deadline,
                },
            )
            .await?
        };

        self.publish_and_send_fresh_connection(
            pool_key,
            active_reservation,
            established,
            request,
            FreshSendContext {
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
            },
        )
        .await
    }
}
