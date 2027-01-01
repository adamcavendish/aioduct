//! One DNS future follows a Send request through fast checkout, FIFO waiting
//! and dial admission for this route.
use super::super::{ConnectionDeadline, HttpEngineCore};
use crate::body::BoxBodySend;
use crate::error::AioductError;
use crate::observer::AttemptObserver;
use crate::pool::{AliasAdmission, AliasResolution, AliasRoute, TcpAdmission};
use crate::runtime::RuntimePoll;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;

#[allow(clippy::too_many_arguments)]
pub(in crate::client) async fn acquire<R: RuntimePoll>(
    core: &HttpEngineCore<BoxBodySend>,
    original_uri: &http::Uri,
    route: AliasRoute<'_>,
    bounded: bool,
    deadline: &mut ConnectionDeadline,
    observer: Option<&AttemptObserver>,
    lookup: impl Future<Output = Result<Vec<SocketAddr>, AioductError>>,
    resolved: &mut Option<Result<Vec<SocketAddr>, AioductError>>,
) -> Result<Option<TcpAdmission<BoxBodySend>>, AioductError> {
    let pool = &core.pool;
    let mut lookup = std::pin::pin!(lookup);
    let checkout = |addrs: &[SocketAddr]| {
        pool.checkout_verified_alias(
            route.target,
            addrs,
            route.alternate,
            route.excluded.map(Arc::as_ref),
            route.tls,
        )
    };
    #[cfg(feature = "http3")]
    let h3_route_changed = || {
        if route.target.h3_endpoint.is_none() {
            return false;
        }
        let still = if core.proxy.is_some() || core.proxy_chain.is_some() {
            let origin_host = route.target.origin.host_str();
            core.alt_svc_cache
                .still_selects_if(route.target, route.alternate, |host, port| {
                    core.alt_svc_target_is_direct(original_uri, &origin_host, host, port)
                })
        } else {
            core.alt_svc_cache
                .still_selects(route.target, route.alternate)
        };
        !still
    };
    #[cfg(not(feature = "http3"))]
    let _ = original_uri;
    let existing = pool.has_alias_candidate(route);
    // An advertised service selects the QUIC dial destination even when
    // its first matching connection appears after this request queues.
    let resolving_h3_route = route.alternate || (existing && route.target.h3_endpoint.is_some());
    if existing {
        // Use a ready alias even at capacity. If DNS suspends, let bounded
        // admission return a sender, reserve a dial, queue or fail immediately.
        let answer = if bounded {
            std::future::poll_fn(|cx| Poll::Ready(lookup.as_mut().poll(cx))).await
        } else {
            Poll::Ready(lookup.as_mut().await)
        };
        if let Poll::Ready(answer) = answer {
            let candidate = answer.as_deref().ok().and_then(checkout);
            let failed = answer.is_err();
            *resolved = Some(answer);
            if let Some(conn) = candidate {
                deadline.check()?;
                return Ok(Some(TcpAdmission::Reuse(conn)));
            }
            if failed && resolving_h3_route {
                return Ok(None);
            }
        }
    }
    if !bounded {
        return Ok(None);
    }
    let mut started = existing;
    let admission = pool
        .acquire_routed::<R>(
            route.target,
            true,
            deadline,
            observer,
            (!existing).then_some(route),
            async {
                started = true;
                let answer = match resolved {
                    Some(answer) => answer,
                    None => resolved.insert(lookup.as_mut().await),
                };
                match answer {
                    Ok(addrs) => AliasResolution::Resolved(Box::new(AliasAdmission {
                        target: route.target.clone(),
                        addrs: addrs.clone(),
                        alternate: route.alternate,
                        excluded: route.excluded.cloned(),
                        tls: route.tls.clone(),
                    })),
                    #[cfg(feature = "http3")]
                    Err(_) if h3_route_changed() => {
                        // Failure of a withdrawn service's DNS must not take
                        // the request out of the original FIFO.
                        AliasResolution::Unavailable
                    }
                    // Dispatch applies the selected H3 route's normal DNS error
                    // policy, including fallback for opportunistic Alt-Svc.
                    Err(_) if resolving_h3_route => AliasResolution::RouteFailed,
                    Err(_) => AliasResolution::Unavailable,
                }
            },
        )
        .await?;
    if matches!(admission, Some(TcpAdmission::Dial(..))) && started && resolved.is_none() {
        #[cfg(feature = "http3")]
        if h3_route_changed() {
            // Dispatch can release this reservation and route the original body
            // without waiting for DNS for the withdrawn service.
            return Ok(admission);
        }
        // A dial slot arrived during resolution. Keep the same DNS operation
        // for the dial and release the reservation if an alias is now available.
        let answer = lookup.await;
        let candidate = answer.as_deref().ok().and_then(checkout);
        *resolved = Some(answer);
        if let Some(conn) = candidate {
            deadline.check()?;
            return Ok(Some(TcpAdmission::Reuse(conn)));
        }
    }
    Ok(admission)
}
