//! Establish a direct HTTP/3 connection or accept a warm handoff from the
//! candidate race. Only the winner of a new handshake publishes a sender.

use std::net::SocketAddr;
use std::pin::pin;

use http::Request;

use super::{
    ConnectionDeadline, DirectRoute, DispatchOutcome, FreshConnectionRequired, HttpEngineCore,
};
use crate::AioductError;
use crate::body::BoxBodySend;
use crate::h3_transport::{self, DialTarget, Endpoints, H3Acquisition};
use crate::observer::{AttemptObserver, ConnectionAcquisitionPhase, ConnectionObservationOwner};
use crate::pool::{ActiveReservation, DialCandidates, PoolKey, PooledConnection};
use crate::runtime::RuntimePoll;
use crate::timeout::race_deadline;
use crate::tls::server_name_host;

/// A withdrawn route returns the unsent request to dispatch. Keep both the
/// acquisition deadline and any requirement to replace a failed sender.
pub(super) fn reroute<B>(
    mut request: Request<B>,
    deadline: ConnectionDeadline,
    fresh_after_pooled_recovery: bool,
) -> DispatchOutcome<B> {
    request.extensions_mut().insert(deadline);
    if fresh_after_pooled_recovery {
        request.extensions_mut().insert(FreshConnectionRequired);
    }
    DispatchOutcome::Retry(request)
}

pub(super) struct Dial<'a> {
    key: &'a PoolKey,
    endpoint: &'a Endpoints,
    server_name: &'a str,
    addrs: &'a [SocketAddr],
    advertised: bool,
    deadline: ConnectionDeadline,
    observer: Option<&'a AttemptObserver>,
}

impl DirectRoute<'_> {
    pub(super) fn prepare_h3_dial<'a>(
        &'a self,
        key: &'a PoolKey,
        endpoint: &'a Endpoints,
        addrs: &'a [SocketAddr],
        advertised: bool,
        deadline: ConnectionDeadline,
    ) -> Dial<'a> {
        Dial {
            key,
            endpoint,
            server_name: server_name_host(self.destination.authority().host()),
            addrs,
            advertised,
            deadline,
            observer: self.observer,
        }
    }
}

impl HttpEngineCore<BoxBodySend> {
    pub(super) async fn dial_h3<R: RuntimePoll>(
        &self,
        dial: Dial<'_>,
        dials: DialCandidates<PooledConnection<BoxBodySend>>,
        mut active: ActiveReservation<BoxBodySend>,
        observation: Option<ConnectionObservationOwner>,
        is_current: impl Fn() -> bool,
    ) -> Result<Option<H3Acquisition>, AioductError> {
        let establishment = observation
            .as_ref()
            .and_then(ConnectionObservationOwner::establishment_scope);
        let mut phase = dial
            .observer
            .and_then(|o| o.acquisition_scope(ConnectionAcquisitionPhase::QuicConnect));
        if dials.member_address().is_some()
            && let (Some(request), Some(owner)) = (dial.observer, observation.as_ref())
        {
            request.link_dial(owner);
        }
        let watch_advertisement = dial.advertised && dials.member_address().is_some();
        let retain_chain = dials.member_address().is_none()
            && self.connection_coalescing
            && self
                .tls
                .as_ref()
                .is_some_and(|tls| tls.can_verify_coalesced());
        let result = {
            let connect = h3_transport::connect_h3_addrs::<R>(
                dial.endpoint,
                dials,
                &mut active,
                DialTarget {
                    addrs: dial.addrs,
                    server_name: dial.server_name,
                    is_current,
                    deadline: dial.deadline.acquisition_deadline(),
                },
                retain_chain,
                observation,
                || {
                    if let Some(phase) = &mut phase {
                        phase.complete();
                    }
                },
            );
            let connect = pin!(connect);
            let bounded = dial.deadline.run::<R, _, _>(connect);
            if watch_advertisement {
                let withdrawn = self
                    .alt_svc_cache
                    .origin_h3_withdrawn::<R>(&dial.key.origin);
                race_deadline(pin!(bounded), withdrawn)
                    .await
                    .unwrap_or(Ok(None))
            } else {
                bounded.await
            }
        };
        if matches!(result, Ok(None)) {
            return Ok(None);
        }
        if let Some(phase) = &mut phase {
            phase.result(&result);
        }
        if let Some(establishment) = &establishment {
            establishment.result(&result);
        }
        let connected = result?;
        let Some(H3Acquisition::Fresh(mut pooled)) = connected else {
            return Ok(connected);
        };
        pooled.alternative_service = dial.advertised;
        self.pool
            .attach_active_reservation(&mut pooled, &mut active);
        let (first, notify) = self.share_multiplex(dial.key, pooled, !self.no_connection_reuse);
        active.established(&first);
        R::spawn_send(notify);
        if !self.no_connection_reuse {
            self.pool.ensure_reaper::<R>();
        }
        Ok(Some(H3Acquisition::Fresh(first)))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::client::AttemptTimeouts;

    #[test]
    fn route_loss_preserves_fresh_admission_and_the_original_connect_deadline() {
        let deadline = AttemptTimeouts::new(Some(Duration::from_secs(1)), None).start_connection();
        for (forwarded, recovered) in [(false, false), (false, true), (true, false)] {
            let mut request = Request::new(());
            if forwarded {
                request.extensions_mut().insert(FreshConnectionRequired);
            }
            let DispatchOutcome::Retry(request) = reroute(request, deadline, recovered) else {
                panic!("route withdrawal must return the unsent request");
            };
            assert_eq!(
                request
                    .extensions()
                    .get::<FreshConnectionRequired>()
                    .is_some(),
                forwarded || recovered
            );
            let resumed = request.extensions().get::<ConnectionDeadline>().unwrap();
            assert_eq!(
                resumed.acquisition_deadline().connect_end(),
                deadline.acquisition_deadline().connect_end()
            );
        }
    }
}
