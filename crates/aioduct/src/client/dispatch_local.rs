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
use super::dispatch_machine::{DispatchMode, DispatchRouteInput, DispatchRoutePlan};
use super::execute_driver::DispatchRequestContext;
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

        let DispatchRoutePlan {
            mut recovery,
            destination,
            balanced,
            h2c_probe_key,
            proxy_plan,
            mut pool_key,
            replay_policy,
            can_stale_retry,
            can_use_pooled_connection,
            ..
        } = plan;
        let authority = destination.authority();

        let direct = DirectRoute {
            uri: original_uri,
            destination: &destination,
            probe_key: h2c_probe_key.as_deref(),
            auto_h1_owner: None,
            observer: attempt_observer,
        };
        let mut pooled_connection = if balanced {
            None
        } else {
            observe_pool_lookup_start(can_use_pooled_connection, attempt_observer);
            let pooled_connection = can_use_pooled_connection
                .then(|| self.core.pool.checkout(&pool_key))
                .flatten();
            observe_pool_lookup_result(
                can_use_pooled_connection,
                pooled_connection.is_some(),
                attempt_observer,
            );
            pooled_connection
        };

        let admit_tcp = self.core.pool.h1_wait_enabled(&pool_key) || pool_key.allows_tcp_h2();
        let mut connection_deadline = timeouts.start_connection_for(recovery);
        let mut admitted_dial = None;
        let mut fresh_after_pooled_recovery = false;
        // Keep discovery active until the sender has been published or consumed.
        let mut _activity;
        let balanced_fresh = loop {
            let conn = if balanced {
                let reuse = can_use_pooled_connection && !fresh_after_pooled_recovery;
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
                    .acquire_tcp::<R>(
                        &pool_key,
                        can_use_pooled_connection,
                        &mut connection_deadline,
                        attempt_observer,
                    )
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
                        auto_h1_owner: None,
                        recovery,
                        attempt_observer,
                        budget,
                        retry_peers: retry_peers.as_deref_mut(),
                        capture_retry_after_receipt,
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
            self.core.pool.record_checkout_miss();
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

            self.core.pool.record_checkout_miss();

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
            },
        )
        .await
    }
}
