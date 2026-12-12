use futures_util::{FutureExt, StreamExt, stream};
use std::future::Future;
use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::{FallbackResolver, Resolve, StaticResolver};

fn query() -> EndpointQuery {
    EndpointQuery {
        host: "service.test".into(),
        port: 80,
        address_family: AddressFamily::Any,
        previous: None,
        allow_view_change: true,
    }
}

#[test]
fn legacy_closure_remains_object_safe_and_reports_unsupported_discovery() {
    let resolve = |_: &str, _: u16| {
        let future: Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> =
            Box::pin(async { Ok("127.0.0.1:80".parse().unwrap()) });
        future
    };
    smol::block_on(async {
        let resolver: &dyn Resolve = &resolve;
        assert_eq!(
            resolver
                .resolve_all("service.test", 80)
                .await
                .unwrap()
                .len(),
            1
        );
        let error = resolver
            .resolve_endpoints(query())
            .next()
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(error, AioductError::Unsupported(_)));
    });
}

#[test]
fn static_empty_is_explicit_and_static_addresses_keep_their_port() {
    smol::block_on(async {
        let mut resolver = StaticResolver::new(None);
        let mut query = query();
        resolver.add(query.host.clone(), Vec::new());
        assert!(
            resolver
                .resolve_all(&query.host, query.port)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            resolver
                .resolve(&query.host, query.port)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrNotAvailable,
        );
        let answer = resolver
            .resolve_endpoints(query.clone())
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.families, EndpointFamilies::Both);
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs.is_empty()));

        query.host = "override.test".into();
        let addr = "127.0.0.1:8443".parse().unwrap();
        resolver.add(query.host.clone(), vec![addr]);
        let answer = resolver
            .resolve_endpoints(query)
            .next()
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == [addr]));

        let error = resolver
            .resolve_endpoints(EndpointQuery {
                host: "unconfigured.test".into(),
                ..self::query()
            })
            .next()
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(error, AioductError::InvalidUrl(_)));
        assert!(error.is_dns());
    });
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
#[test]
fn system_resolver_returns_the_original_io_error() {
    smol::block_on(async {
        let source = io::Error::other("test OS lookup failure");
        let mut answers = system_endpoint_answers(std::future::ready(Err(source)));
        let error = answers.next().await.unwrap().unwrap_err();
        assert!(matches!(error, AioductError::Io(source)
            if source.kind() == io::ErrorKind::Other && source.to_string() == "test OS lookup failure"));
        assert!(answers.next().await.is_none());
    });
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
async fn assert_system_list(resolver: &dyn Resolve) {
    let mut query = query();
    query.host = "localhost".into();
    let mut answers = resolver.resolve_endpoints(query);
    let answer = answers.next().await.unwrap().unwrap();
    assert!(answers.next().await.is_none());
    assert_eq!(answer.families, EndpointFamilies::Both);
    assert!(answer.scope.fqdn.is_none());
    assert!(answer.valid_until.is_none());
    assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs)
        if !addrs.is_empty() && addrs.iter().all(|addr| addr.port() == 80)));
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
#[test]
fn explicit_system_resolver_preserves_os_scope_outside_the_client_runtime() {
    smol::block_on(async {
        let address = crate::SystemResolver
            .resolve("localhost", 80)
            .await
            .unwrap();
        assert!(address.ip().is_loopback());
        assert_eq!(address.port(), 80);
        assert_system_list(&crate::SystemResolver).await;
    });
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_os_scope_is_opaque() {
    assert_system_list(&super::super::tokio_rt::DefaultResolver).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_os_scope_is_opaque() {
    smol::block_on(assert_system_list(&super::super::smol_rt::DefaultResolver));
}

#[cfg(feature = "compio")]
#[test]
fn compio_os_scope_is_opaque() {
    compio_runtime::Runtime::new()
        .unwrap()
        .block_on(assert_system_list(
            &super::super::compio_rt::DefaultResolver,
        ));
}

struct ScriptedResolver {
    answers: Arc<Mutex<Vec<EndpointAnswer>>>,
    stall: Arc<AtomicBool>,
}

impl ScriptedResolver {
    fn new(answers: Arc<Mutex<Vec<EndpointAnswer>>>) -> Self {
        Self {
            answers,
            stall: Arc::default(),
        }
    }
}

impl Resolve for ScriptedResolver {
    fn resolve(
        &self,
        _host: &str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>> {
        Box::pin(std::future::ready(Err(io::ErrorKind::Unsupported.into())))
    }

    fn resolve_endpoints(&self, _query: EndpointQuery) -> EndpointAnswers {
        if self.stall.load(Ordering::Relaxed) {
            return Box::pin(stream::pending());
        }
        let answers = std::mem::take(&mut *self.answers.lock().unwrap());
        Box::pin(stream::iter(answers.into_iter().map(Ok)))
    }
}

#[test]
fn fallback_uses_a_complete_view_before_switching_sources() {
    smol::block_on(async {
        let primary = Arc::new(Mutex::new(Vec::new()));
        let fallback = Arc::new(Mutex::new(vec![complete_endpoints(vec![
            "127.0.0.2:80".parse().unwrap(),
        ])]));
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(primary.clone()),
            ScriptedResolver::new(fallback.clone()),
        );
        let mut query = query();
        let first = resolver
            .resolve_endpoints(query.clone())
            .next()
            .await
            .unwrap()
            .unwrap();
        query.previous = Some(first.scope.clone());

        for outcome in [
            EndpointOutcome::NxDomain,
            EndpointOutcome::Addresses(vec!["127.0.0.1:80".parse().unwrap()]),
        ] {
            let mut insufficient = complete_endpoints(Vec::new());
            insufficient.families = EndpointFamilies::Ipv4;
            insufficient.outcome = outcome;
            *primary.lock().unwrap() = vec![insufficient];
            *fallback.lock().unwrap() =
                vec![complete_endpoints(vec!["127.0.0.2:80".parse().unwrap()])];
            let mut answers = resolver.resolve_endpoints(query.clone());
            assert_eq!(answers.next().await.unwrap().unwrap().scope, first.scope);
            assert!(answers.next().await.is_none());
        }

        *primary.lock().unwrap() = vec![complete_endpoints(vec![
            "127.0.0.1:80".parse().unwrap(),
            "[::1]:80".parse().unwrap(),
        ])];
        *fallback.lock().unwrap() = vec![complete_endpoints(Vec::new())];
        query.allow_view_change = false;
        let empty = resolver
            .resolve_endpoints(query.clone())
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(empty.scope, first.scope);
        assert!(matches!(empty.outcome, EndpointOutcome::Addresses(addrs) if addrs.is_empty()));

        // An empty view must remain selected while the source is unavailable.
        // The primary's addresses are still queued in its fixture.
        let error = resolver
            .resolve_endpoints(query.clone())
            .next()
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(error, AioductError::Io(source) if source.kind() == io::ErrorKind::AddrNotAvailable)
        );
        assert_eq!(primary.lock().unwrap().len(), 1);

        *fallback.lock().unwrap() = vec![complete_endpoints(vec!["127.0.0.3:80".parse().unwrap()])];
        let recovered = resolver
            .resolve_endpoints(query.clone())
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.scope, first.scope);
        assert!(
            matches!(recovered.outcome, EndpointOutcome::Addresses(addrs) if !addrs.is_empty())
        );

        query.allow_view_change = true;
        let selected = resolver
            .resolve_endpoints(query)
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_ne!(selected.scope.view, first.scope.view);
    });
}

#[test]
fn fallback_refresh_uses_current_view_while_primary_is_pending() {
    smol::block_on(async {
        let source = Arc::new(Mutex::new(vec![complete_endpoints(vec![
            "127.0.0.2:80".parse().unwrap(),
        ])]));
        let mut query = query();
        let primary_stall = Arc::new(AtomicBool::new(false));
        let resolver = FallbackResolver::new(
            ScriptedResolver {
                answers: Arc::default(),
                stall: primary_stall.clone(),
            },
            ScriptedResolver::new(source.clone()),
        );
        let old = resolver
            .resolve_endpoints(query.clone())
            .next()
            .await
            .unwrap()
            .unwrap();
        query.previous = Some(old.scope.clone());
        primary_stall.store(true, Ordering::Relaxed);
        *source.lock().unwrap() = vec![complete_endpoints(Vec::new())];

        let withdrawn = resolver
            .resolve_endpoints(query)
            .next()
            .now_or_never()
            .expect("refresh should poll the current view even while the primary is pending")
            .unwrap()
            .unwrap();
        assert_eq!(withdrawn.scope, old.scope);
        assert!(matches!(withdrawn.outcome, EndpointOutcome::Addresses(addrs) if addrs.is_empty()));
    });
}

#[test]
fn fallback_forwards_selected_scoped_failures_in_either_arrival_order() {
    smol::block_on(async {
        for failure_first in [true, false] {
            let mut failure = complete_endpoints(Vec::new());
            failure.families = EndpointFamilies::Ipv4;
            failure.outcome = EndpointOutcome::Failed(AioductError::Timeout);
            let mut positive = complete_endpoints(vec!["[::1]:80".parse().unwrap()]);
            positive.families = EndpointFamilies::Ipv6;
            let answers = if failure_first {
                vec![failure, positive]
            } else {
                vec![positive, failure]
            };
            let resolver = FallbackResolver::new(
                ScriptedResolver::new(Arc::new(Mutex::new(answers))),
                ScriptedResolver {
                    answers: Arc::default(),
                    stall: Arc::new(AtomicBool::new(true)),
                },
            );
            let answers: Vec<_> = resolver.resolve_endpoints(query()).collect().await;
            assert_eq!(answers.len(), 2);
            let answers: Vec<_> = answers.into_iter().map(Result::unwrap).collect();
            assert_eq!(answers[0].scope, answers[1].scope);
            let (failure, positive) = if failure_first {
                (&answers[0], &answers[1])
            } else {
                (&answers[1], &answers[0])
            };
            assert_eq!(failure.families, EndpointFamilies::Ipv4);
            assert!(matches!(
                &failure.outcome,
                EndpointOutcome::Failed(AioductError::Timeout)
            ));
            assert_eq!(positive.families, EndpointFamilies::Ipv6);
            assert!(
                matches!(&positive.outcome, EndpointOutcome::Addresses(addrs) if addrs.len() == 1)
            );
        }
    });
}

#[test]
fn fallback_preserves_lookup_error_when_no_branch_provides_evidence() {
    smol::block_on(async {
        let mut failure = complete_endpoints(Vec::new());
        failure.families = EndpointFamilies::Ipv4;
        failure.outcome = EndpointOutcome::Failed(AioductError::Timeout);
        let resolver = FallbackResolver::new(
            StaticResolver::new(None),
            ScriptedResolver::new(Arc::new(Mutex::new(vec![failure]))),
        );
        let error = resolver
            .resolve_endpoints(query())
            .next()
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(error, AioductError::Timeout));
    });
}

#[test]
fn complete_primary_view_can_replace_a_pending_fallback() {
    smol::block_on(async {
        let primary = Arc::new(Mutex::new(Vec::new()));
        let fallback = Arc::new(Mutex::new(vec![complete_endpoints(vec![
            "127.0.0.2:80".parse().unwrap(),
        ])]));
        let fallback_stall = Arc::new(AtomicBool::new(false));
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(primary.clone()),
            ScriptedResolver {
                answers: fallback,
                stall: fallback_stall.clone(),
            },
        );

        let mut query = query();
        let current = resolver
            .resolve_endpoints(query.clone())
            .next()
            .await
            .unwrap()
            .unwrap();
        query.previous = Some(current.scope.clone());
        fallback_stall.store(true, Ordering::Relaxed);
        let first = "127.0.0.1:80".parse().unwrap();
        *primary.lock().unwrap() = vec![complete_endpoints(vec![first])];

        let replacement = resolver
            .resolve_endpoints(query)
            .next()
            .now_or_never()
            .expect("complete primary result should be available while the fallback waits")
            .unwrap()
            .unwrap();
        assert_ne!(replacement.scope.view, current.scope.view);
        assert!(
            matches!(replacement.outcome, EndpointOutcome::Addresses(addrs) if addrs == [first])
        );
    });
}
