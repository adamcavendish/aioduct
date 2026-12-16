use std::future::ready;
use std::io;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_channel::mpsc;
use futures_util::{FutureExt, StreamExt, stream};
use tokio::time;

use super::*;
use crate::runtime::resolve_plan::TestRuntime;
use crate::{
    AddressFamily, EndpointPlan, FallbackResolver, Resolve, ResolvePlan, ResolveRequest,
    StaticResolver,
};

fn complete_endpoints(addresses: Vec<SocketAddr>) -> EndpointAnswer {
    EndpointAnswer {
        scope: EndpointScope {
            fqdn: None,
            view: EndpointView::default(),
            families: EndpointFamilies::Both,
        },
        families: EndpointFamilies::Both,
        outcome: EndpointOutcome::Addresses(addresses),
        valid_until: None,
    }
}

fn query() -> EndpointQuery {
    EndpointQuery {
        host: "service.test".into(),
        port: 80,
        address_family: AddressFamily::Any,
        selection: EndpointSelection::Initial,
        deadline: None,
    }
}

#[test]
fn closure_remains_object_safe_and_reports_unsupported_discovery() {
    let resolve = |_: ResolveRequest| async { Ok(vec!["127.0.0.1:80".parse().unwrap()]) };
    smol::block_on(async {
        let resolver: &dyn Resolve = &resolve;
        assert_eq!(
            resolver
                .resolve(ResolveRequest::new("service.test", 80))
                .drive::<TestRuntime>()
                .await
                .unwrap()
                .len(),
            1
        );
        let error = resolver
            .resolve_endpoints(query())
            .drive::<TestRuntime>()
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
                .resolve(ResolveRequest::new(&query.host, query.port))
                .drive::<TestRuntime>()
                .await
                .unwrap()
                .is_empty()
        );
        let answer = resolver
            .resolve_endpoints(query.clone())
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.families, EndpointFamilies::Both);
        assert_eq!(answer.scope.families, EndpointFamilies::Both);
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs.is_empty()));

        query.host = "override.test".into();
        let addr = "127.0.0.1:8443".parse().unwrap();
        resolver.add(query.host.clone(), vec![addr]);
        let answer = resolver
            .resolve_endpoints(query)
            .drive::<TestRuntime>()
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
            .drive::<TestRuntime>()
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
        let mut answers = system_list_answers(ready(Err(source)), query()).drive::<TestRuntime>();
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
    let mut answers = resolver.resolve_endpoints(query).drive::<TestRuntime>();
    let answer = answers.next().await.unwrap().unwrap();
    assert!(answers.next().await.is_none());
    assert_eq!(answer.families, EndpointFamilies::Both);
    assert_eq!(answer.scope.families, EndpointFamilies::Both);
    assert!(answer.scope.fqdn.is_none());
    assert!(answer.valid_until.is_none());
    assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs)
        if !addrs.is_empty() && addrs.iter().all(|addr| addr.port() == 80)));
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
#[test]
fn explicit_system_resolver_preserves_os_scope_outside_the_client_runtime() {
    smol::block_on(async {
        let addresses = crate::SystemResolver
            .resolve(ResolveRequest::new("localhost", 80))
            .drive::<TestRuntime>()
            .await
            .unwrap();
        assert!(!addresses.is_empty());
        assert!(
            addresses
                .iter()
                .all(|a| a.ip().is_loopback() && a.port() == 80)
        );
        assert_system_list(&crate::SystemResolver).await;
    });
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
#[test]
fn explicit_system_resolver_honors_an_expired_deadline_outside_tokio() {
    smol::block_on(async {
        let mut answers = crate::SystemResolver
            .resolve_endpoints(EndpointQuery {
                host: "localhost".into(),
                deadline: Some(Instant::now()),
                ..query()
            })
            .drive::<TestRuntime>();
        assert!(matches!(
            answers.next().await,
            Some(Err(AioductError::Timeout))
        ));
        assert!(answers.next().await.is_none());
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
    fn resolve(&self, _request: ResolveRequest) -> ResolvePlan {
        ResolvePlan::ready(Err(io::Error::from(io::ErrorKind::Unsupported).into()))
    }

    fn resolve_endpoints(&self, _query: EndpointQuery) -> EndpointPlan {
        if self.stall.load(Ordering::Relaxed) {
            return EndpointPlan::from_stream(stream::pending());
        }
        let answers = mem::take(&mut *self.answers.lock().unwrap());
        EndpointPlan::from_stream(stream::iter(answers.into_iter().map(Ok)))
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
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        query.selection = EndpointSelection::Refresh(first.scope.clone());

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
            let mut answers = resolver
                .resolve_endpoints(query.clone())
                .drive::<TestRuntime>();
            assert_eq!(answers.next().await.unwrap().unwrap().scope, first.scope);
            assert!(answers.next().await.is_none());
        }

        *primary.lock().unwrap() = vec![complete_endpoints(vec![
            "127.0.0.1:80".parse().unwrap(),
            "[::1]:80".parse().unwrap(),
        ])];
        *fallback.lock().unwrap() = vec![complete_endpoints(Vec::new())];
        query.selection = EndpointSelection::Pinned(first.scope.clone());
        let empty = resolver
            .resolve_endpoints(query.clone())
            .drive::<TestRuntime>()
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
            .drive::<TestRuntime>()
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
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.scope, first.scope);
        assert!(
            matches!(recovered.outcome, EndpointOutcome::Addresses(addrs) if !addrs.is_empty())
        );

        query.selection = EndpointSelection::Refresh(first.scope.clone());
        let selected = resolver
            .resolve_endpoints(query)
            .drive::<TestRuntime>()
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
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        query.selection = EndpointSelection::Refresh(old.scope.clone());
        primary_stall.store(true, Ordering::Relaxed);
        *source.lock().unwrap() = vec![complete_endpoints(Vec::new())];

        let withdrawn = resolver
            .resolve_endpoints(query)
            .drive::<TestRuntime>()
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
            let answers: Vec<_> = resolver
                .resolve_endpoints(query())
                .drive::<TestRuntime>()
                .collect()
                .await;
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
            .drive::<TestRuntime>()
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
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        query.selection = EndpointSelection::Refresh(current.scope.clone());
        fallback_stall.store(true, Ordering::Relaxed);
        let first = "127.0.0.1:80".parse().unwrap();
        *primary.lock().unwrap() = vec![complete_endpoints(vec![first])];

        let replacement = resolver
            .resolve_endpoints(query)
            .drive::<TestRuntime>()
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

#[test]
fn a_fast_fallback_does_not_cancel_the_primary_refresh() {
    smol::block_on(async {
        let primary = Arc::new(Mutex::new(Vec::new()));
        let secondary = Arc::new(Mutex::new(Vec::new()));
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(primary.clone()),
            ScriptedResolver::new(secondary.clone()),
        );
        let fallback_addr = "192.0.2.2:80".parse().unwrap();
        let primary_addr = "192.0.2.1:80".parse().unwrap();
        let mut query = query();
        secondary
            .lock()
            .unwrap()
            .push(complete_endpoints(vec![fallback_addr]));
        let current = resolver
            .resolve_endpoints(query.clone())
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        query.selection = EndpointSelection::Refresh(current.scope.clone());
        secondary
            .lock()
            .unwrap()
            .push(complete_endpoints(vec![fallback_addr]));
        primary
            .lock()
            .unwrap()
            .push(complete_endpoints(vec![primary_addr]));
        let mut refresh = resolver.resolve_endpoints(query).drive::<TestRuntime>();
        assert_eq!(refresh.next().await.unwrap().unwrap().scope, current.scope);
        let replacement = refresh
            .next()
            .await
            .expect("primary must still be polled")
            .unwrap();
        assert_ne!(replacement.scope.view, current.scope.view);
        assert!(
            matches!(replacement.outcome, EndpointOutcome::Addresses(a) if a == [primary_addr])
        );
        assert!(refresh.next().await.is_none());
    });
}

fn source(f: impl Fn(EndpointQuery) -> EndpointAnswers + Send + Sync + 'static) -> impl Resolve {
    struct Source<F>(F);

    impl<F: Fn(EndpointQuery) -> EndpointAnswers + Send + Sync + 'static> Resolve for Source<F> {
        fn resolve(&self, _: ResolveRequest) -> ResolvePlan {
            ResolvePlan::ready(Err(io::Error::from(io::ErrorKind::Unsupported).into()))
        }

        fn resolve_endpoints(&self, query: EndpointQuery) -> EndpointPlan {
            EndpointPlan::from_answers((self.0)(query))
        }
    }
    Source(f)
}

fn adopted_scope(families: EndpointFamilies) -> EndpointScope {
    let mut scope = complete_endpoints(Vec::new()).scope;
    scope.families = families;
    scope
        .view
        .prepend_branch(ResolutionBranch::Fallback, families);
    scope
}

fn adopted() -> EndpointQuery {
    EndpointQuery {
        selection: EndpointSelection::Refresh(adopted_scope(EndpointFamilies::Both)),
        ..query()
    }
}

fn v4_answer() -> EndpointAnswer {
    let mut answer = complete_endpoints(vec!["192.0.2.1:80".parse().unwrap()]);
    answer.families = EndpointFamilies::Ipv4;
    answer
}

fn no_data(families: EndpointFamilies) -> EndpointAnswer {
    let mut answer = complete_endpoints(Vec::new());
    answer.families = families;
    answer.outcome = EndpointOutcome::NoData;
    answer
}

#[test]
fn initial_lookup_never_treats_ineligible_addresses_as_negative_evidence() {
    for declared in [
        EndpointFamilies::Ipv6,
        EndpointFamilies::Ipv4,
        EndpointFamilies::Both,
    ] {
        let resolver = FallbackResolver::new(
            source(move |_| {
                let mut other = complete_endpoints(vec!["[2001:db8::9]:80".parse().unwrap()]);
                other.scope.families = declared;
                other.families = declared;
                Box::pin(stream::iter([Ok(other)]))
            }),
            source(|_| {
                let mut answer = no_data(EndpointFamilies::Ipv4);
                answer.scope.families = EndpointFamilies::Ipv4;
                Box::pin(stream::iter([Ok(answer)]))
            }),
        );
        let mut answers = resolver
            .resolve_endpoints(EndpointQuery {
                address_family: AddressFamily::Ipv4Only,
                ..query()
            })
            .drive::<TestRuntime>();
        let negative = answers.next().now_or_never().unwrap().unwrap().unwrap();
        assert!(negative.scope.view.starts_with_fallback(), "{negative:?}");
        assert_eq!(negative.families, EndpointFamilies::Ipv4);
        assert!(matches!(negative.outcome, EndpointOutcome::NoData));
        assert!(answers.next().now_or_never().unwrap().is_none());
    }
}

#[test]
fn an_explicit_ipv4_answer_keeps_mapped_addresses_under_dual_stack_policies() {
    let mapped = "[::ffff:192.0.2.1]:8443".parse().unwrap();
    let expected = "192.0.2.1:8443".parse::<SocketAddr>().unwrap();
    for address_family in [
        AddressFamily::Any,
        AddressFamily::PreferIpv4,
        AddressFamily::PreferIpv6,
        AddressFamily::Ipv4Only,
    ] {
        let resolver = FallbackResolver::new(
            source(move |_| {
                let mut answer = complete_endpoints(vec![mapped]);
                answer.scope.families = EndpointFamilies::Ipv4;
                answer.families = EndpointFamilies::Ipv4;
                Box::pin(stream::iter([Ok(answer)]))
            }),
            source(|_| panic!("the primary supplied an eligible IPv4 address")),
        );
        let mut answers = resolver
            .resolve_endpoints(EndpointQuery {
                address_family,
                ..query()
            })
            .drive::<TestRuntime>();
        let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(a) if a == [expected]));
    }
}

#[test]
fn initial_nodata_for_the_only_eligible_family_survives_a_failed_backup() {
    let resolver = FallbackResolver::new(
        source(|_| Box::pin(stream::iter([Ok(no_data(EndpointFamilies::Ipv4))]))),
        source(|_| Box::pin(stream::iter([Err(AioductError::Timeout)]))),
    );
    let mut answers = resolver
        .resolve_endpoints(EndpointQuery {
            address_family: AddressFamily::Ipv4Only,
            ..query()
        })
        .drive::<TestRuntime>();
    let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_eq!(answer.scope.families, EndpointFamilies::Both);
    assert_eq!(answer.families, EndpointFamilies::Ipv4);
    assert!(matches!(answer.outcome, EndpointOutcome::NoData));
}

#[test]
fn initial_lookup_projects_joint_addresses_without_narrowing_the_scope() {
    let v4 = "192.0.2.9:80".parse().unwrap();
    let v6 = "[2001:db8::9]:80".parse().unwrap();
    for (address_family, families, expected) in [
        (AddressFamily::Ipv4Only, EndpointFamilies::Ipv4, v4),
        (AddressFamily::Ipv6Only, EndpointFamilies::Ipv6, v6),
    ] {
        let resolver = FallbackResolver::new(
            source(move |_| Box::pin(stream::iter([Ok(complete_endpoints(vec![v4, v6]))]))),
            source(|_| panic!("the primary has a usable address")),
        );
        let mut answers = resolver
            .resolve_endpoints(EndpointQuery {
                address_family,
                ..query()
            })
            .drive::<TestRuntime>();
        let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
        assert_eq!(answer.scope.families, EndpointFamilies::Both);
        assert_eq!(answer.families, families);
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == [expected]));
        assert!(answers.next().now_or_never().unwrap().is_none());
    }
}

#[test]
fn initial_unscoped_failure_starts_the_backup_without_waiting_for_eof() {
    let resolver = FallbackResolver::new(
        source(|_| {
            Box::pin(
                stream::iter([Err(io::Error::other("failed").into())]).chain(stream::pending()),
            )
        }),
        source(|_| Box::pin(stream::iter([Ok(v4_answer())]))),
    );
    let mut answers = resolver
        .resolve_endpoints(EndpointQuery {
            deadline: None,
            ..query()
        })
        .drive::<TestRuntime>();
    let answer = answers
        .next()
        .now_or_never()
        .expect("backup should start immediately")
        .unwrap()
        .unwrap();
    assert!(answer.scope.view.starts_with_fallback());
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn refresh_keeps_the_initial_service_policy_when_the_source_covers_both_families() {
    let v4 = "192.0.2.9:80".parse().unwrap();
    let v6 = "[2001:db8::9]:80".parse().unwrap();
    for (family, ineligible) in [(AddressFamily::Ipv4Only, v6), (AddressFamily::Ipv6Only, v4)] {
        let resolver = FallbackResolver::new(
            source(move |q| match q.selection {
                EndpointSelection::Initial => {
                    Box::pin(stream::iter([Ok(complete_endpoints(vec![v4, v6]))]))
                }
                _ => Box::pin(stream::iter([Err(io::Error::other("failed").into())])),
            }),
            source(move |_| Box::pin(stream::iter([Ok(complete_endpoints(vec![ineligible]))]))),
        );
        let initial = EndpointQuery {
            address_family: family,
            ..query()
        };
        let answer = resolver
            .resolve_endpoints(initial.clone())
            .drive::<TestRuntime>()
            .next()
            .now_or_never()
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(answer.scope.families, EndpointFamilies::Both);
        let mut refresh = resolver
            .resolve_endpoints(EndpointQuery {
                selection: EndpointSelection::Refresh(answer.scope),
                ..initial
            })
            .drive::<TestRuntime>();
        assert!(matches!(
            refresh.next().now_or_never(),
            Some(Some(Err(AioductError::Io(_))))
        ));
        assert!(refresh.next().now_or_never().unwrap().is_none());
    }
}

#[test]
fn a_projected_joint_answer_does_not_prove_complete_replacement_coverage() {
    let resolver = FallbackResolver::new(
        source(|_| {
            Box::pin(stream::iter([Ok(complete_endpoints(vec![
                "192.0.2.9:80".parse().unwrap(),
                "[2001:db8::9]:80".parse().unwrap(),
            ]))]))
        }),
        source(|_| {
            let mut current = v4_answer();
            current.scope.families = EndpointFamilies::Ipv4;
            Box::pin(stream::iter([Ok(current)]))
        }),
    );
    let scope = adopted_scope(EndpointFamilies::Ipv4);
    let mut answers = resolver
        .resolve_endpoints(EndpointQuery {
            address_family: AddressFamily::Ipv4Only,
            selection: EndpointSelection::Refresh(scope.clone()),
            ..query()
        })
        .drive::<TestRuntime>();
    let current = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_eq!(current.scope, scope);
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn initial_lookup_rejects_a_late_positive_from_a_conflicting_view() {
    let addr = "192.0.2.9:80".parse().unwrap();
    let mut nx = v4_answer();
    nx.outcome = EndpointOutcome::NxDomain;
    let mut selected = complete_endpoints(vec![addr]);
    selected.scope.view = EndpointView::new();
    let mut expected = selected.scope.clone();
    expected
        .view
        .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
    let mut late = complete_endpoints(vec!["[2001:db8::1]:80".parse().unwrap()]);
    late.families = EndpointFamilies::Ipv6;
    let resolver = FallbackResolver::new(
        ScriptedResolver::new(Arc::new(Mutex::new(vec![nx, selected, late]))),
        source(|_| panic!("primary has a complete usable view")),
    );
    let mut answers = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_eq!(answer.scope, expected);
    assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == [addr]));
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn initial_lookup_keeps_the_fallback_negative_separate_from_a_failed_view() {
    let mut negative = no_data(EndpointFamilies::Both);
    negative.scope.view = EndpointView::new();
    let mut expected = negative.scope.clone();
    expected
        .view
        .prepend_branch(ResolutionBranch::Fallback, EndpointFamilies::Both);
    let resolver = FallbackResolver::new(
        source(|_| {
            Box::pin(stream::iter([Err(
                io::Error::other("primary unavailable").into()
            )]))
        }),
        ScriptedResolver::new(Arc::new(Mutex::new(vec![
            failed(EndpointFamilies::Ipv4),
            negative,
        ]))),
    );
    let mut answers = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_eq!(answer.scope, expected);
    assert!(matches!(answer.outcome, EndpointOutcome::NoData));
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn initial_lookup_rejects_overlapping_negatives_but_keeps_other_views_eligible() {
    let mut other = no_data(EndpointFamilies::Ipv4);
    other.scope.view = EndpointView::new();
    let mut expected = other.scope.clone();
    let mut second = no_data(EndpointFamilies::Ipv6);
    second.scope = expected.clone();
    expected
        .view
        .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
    let resolver = FallbackResolver::new(
        ScriptedResolver::new(Arc::new(Mutex::new(vec![
            no_data(EndpointFamilies::Ipv4),
            other,
            no_data(EndpointFamilies::Both),
            second,
        ]))),
        source(|_| Box::pin(stream::empty())),
    );
    let mut answers = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    for family in [EndpointFamilies::Ipv4, EndpointFamilies::Ipv6] {
        let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
        assert_eq!(answer.scope, expected);
        assert_eq!(answer.families, family);
        assert!(matches!(answer.outcome, EndpointOutcome::NoData));
    }
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn initial_lookup_does_not_switch_to_an_incomplete_second_view() {
    let mut positive = v4_answer();
    positive.scope.view = EndpointView::new();
    let resolver = FallbackResolver::new(
        ScriptedResolver::new(Arc::new(Mutex::new(vec![
            no_data(EndpointFamilies::Ipv6),
            positive,
        ]))),
        source(|_| Box::pin(stream::iter([Ok(v4_answer())]))),
    );
    let mut answers = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert!(answer.scope.view.starts_with_fallback());
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn refresh_does_not_forward_old_view_answers_after_a_same_branch_replacement() {
    let mut replacement = complete_endpoints(vec!["192.0.2.9:80".parse().unwrap()]);
    replacement.scope.view = EndpointView::new();
    let mut expected = replacement.scope.clone();
    expected
        .view
        .prepend_branch(ResolutionBranch::Fallback, EndpointFamilies::Both);
    let resolver = FallbackResolver::new(
        source(|_| Box::pin(stream::empty())),
        ScriptedResolver::new(Arc::new(Mutex::new(vec![
            v4_answer(),
            replacement,
            no_data(EndpointFamilies::Ipv6),
        ]))),
    );
    let mut answers = resolver.resolve_endpoints(adopted()).drive::<TestRuntime>();
    let current = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_eq!(&current.scope, adopted().selection.scope().unwrap());
    let new = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_eq!(new.scope, expected);
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn replacement_waits_for_coverage_but_not_for_either_stream_to_close() {
    let (tx, rx) = mpsc::unbounded();
    let rx = Mutex::new(Some(rx));
    let resolver = FallbackResolver::new(
        source(move |q| {
            assert_eq!(q.selection, EndpointSelection::Initial);
            Box::pin(rx.lock().unwrap().take().unwrap())
        }),
        source(|q| {
            let Some(scope) = q.selection.scope() else {
                panic!()
            };
            assert_eq!(scope.view, EndpointView::default());
            Box::pin(stream::iter([Ok(v4_answer())]).chain(stream::pending()))
        }),
    );
    let mut answers = resolver.resolve_endpoints(adopted()).drive::<TestRuntime>();
    let current = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert!(current.scope.view.starts_with_fallback());
    tx.unbounded_send(Ok(v4_answer())).unwrap();
    assert!(answers.next().now_or_never().is_none());

    let mut v6 = complete_endpoints(Vec::new());
    v6.families = EndpointFamilies::Ipv6;
    v6.outcome = EndpointOutcome::NoData;
    tx.unbounded_send(Ok(v6)).unwrap();
    let first = answers.next().now_or_never().unwrap().unwrap().unwrap();
    let second = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_ne!(first.scope, current.scope);
    assert_eq!(first.scope, second.scope);
    assert!(matches!(first.outcome, EndpointOutcome::Addresses(_)));
    assert!(matches!(second.outcome, EndpointOutcome::NoData));
    assert!(tx.is_closed());
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn a_replacement_cannot_combine_names_views_or_incompatible_families() {
    for case in 0..5 {
        let mut v6 = complete_endpoints(Vec::new());
        v6.families = EndpointFamilies::Ipv6;
        v6.outcome = EndpointOutcome::NoData;
        match case {
            0 => v6.scope.fqdn = Some("another.test.".into()),
            1 => v6.scope.view = EndpointView::new(),
            2 => v6.outcome = EndpointOutcome::NxDomain,
            3 => v6.outcome = EndpointOutcome::Failed(AioductError::Timeout),
            _ => v6.scope.families = EndpointFamilies::Ipv4,
        }
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(Arc::new(Mutex::new(vec![v4_answer(), v6]))),
            source(|_| Box::pin(stream::iter([Ok(v4_answer())]))),
        );
        let answers = smol::block_on(
            resolver
                .resolve_endpoints(adopted())
                .drive::<TestRuntime>()
                .collect::<Vec<_>>(),
        );
        assert_eq!(answers.len(), 1);
        assert!(
            answers[0]
                .as_ref()
                .unwrap()
                .scope
                .view
                .starts_with_fallback()
        );
    }
}

fn replacements_after_refresh(candidates: Vec<EndpointAnswer>) -> Vec<EndpointAnswer> {
    let resolver = FallbackResolver::new(
        ScriptedResolver::new(Arc::new(Mutex::new(candidates))),
        source(|_| Box::pin(stream::iter([Ok(v4_answer())]))),
    );
    smol::block_on(async {
        let mut answers = resolver.resolve_endpoints(adopted()).drive::<TestRuntime>();
        let current = answers.next().await.unwrap().unwrap();
        assert!(current.scope.view.starts_with_fallback());
        answers.map(Result::unwrap).collect().await
    })
}

#[test]
fn a_replacement_cannot_shrink_its_scope_to_complete_an_incomplete_answer() {
    let mut narrowed = v4_answer();
    narrowed.scope.families = EndpointFamilies::Ipv4;
    assert!(replacements_after_refresh(vec![v4_answer(), narrowed]).is_empty());
}

#[test]
fn replacement_rejects_a_joint_answer_after_overlapping_family_evidence() {
    let joint = complete_endpoints(vec!["192.0.2.2:80".parse().unwrap()]);
    assert!(replacements_after_refresh(vec![no_data(EndpointFamilies::Ipv4), joint]).is_empty());
}

#[test]
fn replacement_rejects_a_positive_answer_after_nxdomain_in_the_same_scope() {
    let mut nx = complete_endpoints(Vec::new());
    nx.outcome = EndpointOutcome::NxDomain;
    let joint = complete_endpoints(vec!["192.0.2.2:80".parse().unwrap()]);
    assert!(replacements_after_refresh(vec![nx, joint]).is_empty());
}

#[test]
fn replacement_keeps_other_scopes_eligible_after_duplicate_family_answers() {
    let mut other_v4 = v4_answer();
    other_v4.scope.view = EndpointView::new();
    let mut other_v6 = no_data(EndpointFamilies::Ipv6);
    other_v6.scope = other_v4.scope.clone();
    let mut expected = other_v4.scope.clone();
    expected
        .view
        .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
    let answers = replacements_after_refresh(vec![
        v4_answer(),
        other_v4,
        v4_answer(),
        complete_endpoints(vec!["192.0.2.2:80".parse().unwrap()]),
        other_v6,
    ]);
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0].scope, expected);
    assert_eq!(answers[1].scope, expected);
    assert_eq!(answers[0].families, EndpointFamilies::Ipv4);
    assert_eq!(answers[1].families, EndpointFamilies::Ipv6);
}

#[test]
fn nested_pins_only_call_the_original_source_and_keep_the_deadline() {
    let mut query = adopted();
    let mut scope = query.selection.scope().unwrap().clone();
    scope
        .view
        .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
    query.selection = EndpointSelection::Pinned(scope.clone());
    let end = Instant::now() + Duration::from_secs(5);
    query.deadline = Some(end);
    let inner = FallbackResolver::new(
        source(|_| panic!("pinned fallback must skip the inner primary")),
        source(move |q| {
            assert_eq!(q.deadline, Some(end));
            assert_eq!(q.selection, EndpointSelection::Pinned(v4_answer().scope));
            let mut foreign = v4_answer();
            foreign.scope.view = EndpointView::new();
            Box::pin(stream::iter([Ok(v4_answer()), Ok(foreign)]))
        }),
    );
    let resolver = StaticResolver::with_fallback(FallbackResolver::new(
        inner,
        source(|_| panic!("pinned primary must skip the outer fallback")),
    ));
    let mut answers = resolver.resolve_endpoints(query).drive::<TestRuntime>();
    assert_eq!(
        answers
            .next()
            .now_or_never()
            .unwrap()
            .unwrap()
            .unwrap()
            .scope,
        scope
    );
    assert!(answers.next().now_or_never().unwrap().is_none());
}

// Lightweight test `Clock` adapter backed by Tokio's paused time for testing
// `EndpointStream` directly without constructing a full `RuntimeCompletion`.
#[derive(Clone, Copy)]
struct PausedClock;

impl Clock for PausedClock {
    type Mode = crate::mode::SendMode;
    type Sleep = time::Sleep;

    fn now(self) -> Instant {
        time::Instant::now().into_std()
    }

    fn until(self, end: Instant) -> Self::Sleep {
        time::sleep_until(end.into())
    }
}

#[tokio::test(start_paused = true)]
async fn initial_lookup_starts_the_backup_at_half_the_remaining_budget() {
    let start = PausedClock.now();
    let end = start + Duration::from_secs(10);
    let resolver = FallbackResolver::new(
        source(move |q| {
            assert_eq!(q.deadline, Some(end));
            Box::pin(stream::pending())
        }),
        source(move |q| {
            assert_eq!(q.deadline, Some(end));
            assert_eq!(PausedClock.now(), start + Duration::from_secs(6));
            Box::pin(stream::iter([Ok(v4_answer())]))
        }),
    );
    let mut answers = resolver.resolve_with_clock(
        EndpointQuery {
            deadline: Some(end),
            ..query()
        },
        PausedClock,
    );

    // The first poll has eight seconds left. The head start is four seconds.
    time::advance(Duration::from_secs(2)).await;
    assert!(answers.next().now_or_never().is_none());
    time::advance(Duration::from_millis(3999)).await;
    assert!(answers.next().now_or_never().is_none());
    let first = answers.next().await.unwrap().unwrap();
    assert!(first.scope.view.starts_with_fallback());
    assert!(answers.next().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn expiry_cancels_pending_lookups_and_skips_unstarted_branches() {
    let expired = EndpointQuery {
        deadline: Some(PausedClock.now()),
        ..query()
    };
    let resolver = FallbackResolver::new(
        source(|_| panic!("expired primary")),
        source(|_| panic!("expired fallback")),
    );
    let mut answers = resolver.resolve_with_clock(expired, PausedClock);
    assert!(matches!(
        answers.next().await,
        Some(Err(AioductError::Timeout))
    ));
    assert!(answers.next().await.is_none());

    let (tx, rx) = mpsc::unbounded();
    let rx = Mutex::new(Some(rx));
    let resolver = FallbackResolver::new(
        source(move |_| Box::pin(rx.lock().unwrap().take().unwrap())),
        source(|_| Box::pin(stream::pending())),
    );
    let end = PausedClock.now() + Duration::from_secs(1);
    let mut answers = resolver.resolve_with_clock(
        EndpointQuery {
            deadline: Some(end),
            ..adopted()
        },
        PausedClock,
    );
    assert!(answers.next().now_or_never().is_none());
    time::advance(Duration::from_millis(999)).await;
    assert!(answers.next().now_or_never().is_none());
    assert!(!tx.is_closed());
    time::advance(Duration::from_millis(1)).await;
    assert!(matches!(
        answers.next().now_or_never(),
        Some(Some(Err(AioductError::Timeout)))
    ));
    assert!(tx.is_closed());
    assert!(answers.next().await.is_none());
}

#[test]
fn native_timer_wakes_a_pending_stream_outside_tokio() {
    let end = Instant::now() + Duration::from_millis(10);
    let mut answers = EndpointPlan::from_stream(stream::pending())
        .with_deadline(Some(end))
        .drive::<TestRuntime>();
    assert!(matches!(
        smol::block_on(answers.next()),
        Some(Err(AioductError::Timeout))
    ));
    assert!(Instant::now() >= end);
}

#[test]
fn static_partial_refresh_preserves_scope_and_rejects_a_foreign_pin() {
    smol::block_on(async {
        let mut resolver = StaticResolver::new(None);
        let mut q = query();
        let v4 = "192.0.2.1:8443".parse().unwrap();
        resolver.add(
            q.host.clone(),
            vec![v4, "[2001:db8::1]:8443".parse().unwrap()],
        );
        let mut scope = resolver
            .resolve_endpoints(q.clone())
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap()
            .scope;
        q.selection = EndpointSelection::Refresh(scope.clone());
        q.address_family = AddressFamily::Ipv4Only;
        let answer = resolver
            .resolve_endpoints(q.clone())
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.scope, scope);
        assert_eq!(answer.families, EndpointFamilies::Ipv4);
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(a) if a == [v4]));

        scope.view = EndpointView::new();
        q.selection = EndpointSelection::Pinned(scope);
        assert!(
            resolver
                .resolve_endpoints(q)
                .drive::<TestRuntime>()
                .next()
                .await
                .unwrap()
                .is_err()
        );
    });
}

#[test]
fn dropping_a_refresh_cancels_both_live_branches() {
    let (primary, rx1) = mpsc::unbounded();
    let (fallback, rx2) = mpsc::unbounded();
    let rx1 = Mutex::new(Some(rx1));
    let rx2 = Mutex::new(Some(rx2));
    let resolver = FallbackResolver::new(
        source(move |q| {
            assert_eq!(q.address_family, AddressFamily::Any);
            Box::pin(rx1.lock().unwrap().take().unwrap())
        }),
        source(move |q| {
            assert_eq!(q.address_family, AddressFamily::Ipv4Only);
            Box::pin(rx2.lock().unwrap().take().unwrap())
        }),
    );
    let mut q = adopted();
    q.address_family = AddressFamily::Ipv4Only;
    let mut answers = resolver.resolve_endpoints(q).drive::<TestRuntime>();
    fallback.unbounded_send(Ok(v4_answer())).unwrap();
    assert!(answers.next().now_or_never().unwrap().unwrap().is_ok());
    assert!(!primary.is_closed() && !fallback.is_closed());
    drop(answers);
    assert!(primary.is_closed() && fallback.is_closed());
}

#[tokio::test(start_paused = true)]
async fn timeout_after_a_fallback_answer_does_not_turn_success_into_failure() {
    let resolver = FallbackResolver::new(
        source(|_| Box::pin(stream::pending())),
        source(|_| Box::pin(stream::iter([Ok(v4_answer())]))),
    );
    let end = PausedClock.now() + Duration::from_secs(1);
    let mut answers = resolver.resolve_with_clock(
        EndpointQuery {
            deadline: Some(end),
            ..adopted()
        },
        PausedClock,
    );
    assert!(answers.next().await.unwrap().is_ok());
    assert!(answers.next().now_or_never().is_none());
    assert!(answers.next().await.is_none());
    assert_eq!(PausedClock.now(), end);
}

#[test]
fn later_views_from_the_selected_branch_also_need_complete_coverage() {
    for complete in [false, true] {
        let resolver = FallbackResolver::new(
            source(|_| Box::pin(stream::empty())),
            source(move |_| {
                let mut next = v4_answer();
                next.scope.view = EndpointView::new();
                let mut v6 = complete_endpoints(Vec::new());
                v6.scope = next.scope.clone();
                v6.families = EndpointFamilies::Ipv6;
                v6.outcome = EndpointOutcome::NoData;
                let items = [v4_answer(), next]
                    .into_iter()
                    .chain(complete.then_some(v6));
                Box::pin(stream::iter(items.map(Ok)))
            }),
        );
        let mut answers = resolver.resolve_endpoints(adopted()).drive::<TestRuntime>();
        let current = answers.next().now_or_never().unwrap().unwrap().unwrap();
        assert_eq!(&current.scope, adopted().selection.scope().unwrap());
        if complete {
            let a = answers.next().now_or_never().unwrap().unwrap().unwrap();
            let aaaa = answers.next().now_or_never().unwrap().unwrap().unwrap();
            assert_ne!(a.scope, current.scope);
            assert_eq!(a.scope, aaaa.scope);
        }
        assert!(answers.next().now_or_never().unwrap().is_none());
    }
}

fn failed(families: EndpointFamilies) -> EndpointAnswer {
    let mut answer = complete_endpoints(Vec::new());
    answer.families = families;
    answer.outcome = EndpointOutcome::Failed(AioductError::Timeout);
    answer
}

#[test]
fn partial_refresh_accepts_a_complete_replacement_on_the_other_family() {
    for (requested, missing, available, addr) in [
        (
            AddressFamily::Ipv4Only,
            EndpointFamilies::Ipv4,
            EndpointFamilies::Ipv6,
            "[2001:db8::1]:80",
        ),
        (
            AddressFamily::Ipv6Only,
            EndpointFamilies::Ipv6,
            EndpointFamilies::Ipv4,
            "192.0.2.1:80",
        ),
    ] {
        let inner = FallbackResolver::new(
            source(move |q| {
                assert_eq!(q.address_family, AddressFamily::Any);
                let mut empty = complete_endpoints(Vec::new());
                empty.families = missing;
                empty.outcome = EndpointOutcome::NoData;
                let mut positive = complete_endpoints(vec![addr.parse().unwrap()]);
                positive.families = available;
                Box::pin(stream::iter([Ok(empty), Ok(positive)]))
            }),
            source(move |q| {
                assert_eq!(q.address_family, requested);
                Box::pin(stream::iter([Err(AioductError::Timeout)]))
            }),
        );
        // Both the inner and outer combiners must use the full service policy.
        let resolver = FallbackResolver::new(inner, source(|_| Box::pin(stream::empty())));
        let mut scope = adopted().selection.scope().unwrap().clone();
        scope
            .view
            .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
        let mut answers = resolver
            .resolve_endpoints(EndpointQuery {
                address_family: requested,
                selection: EndpointSelection::Refresh(scope.clone()),
                ..query()
            })
            .drive::<TestRuntime>();
        let first = answers.next().now_or_never().unwrap().unwrap().unwrap();
        let second = answers.next().now_or_never().unwrap().unwrap().unwrap();
        assert_ne!(first.scope, scope);
        assert_eq!(first.scope, second.scope);
        assert_eq!(first.families, missing);
        assert!(matches!(first.outcome, EndpointOutcome::NoData));
        assert_eq!(second.families, available);
        assert!(matches!(second.outcome, EndpointOutcome::Addresses(a) if a.len() == 1));
        assert!(answers.next().now_or_never().unwrap().is_none());
    }
}

#[test]
fn a_single_family_policy_still_excludes_an_ineligible_replacement() {
    let resolver = FallbackResolver::new(
        source(|q| {
            assert_eq!(q.address_family, AddressFamily::Ipv4Only);
            let mut other = complete_endpoints(vec!["[2001:db8::1]:80".parse().unwrap()]);
            other.scope.families = EndpointFamilies::Ipv6;
            other.families = EndpointFamilies::Ipv6;
            Box::pin(stream::iter([Ok(other)]))
        }),
        source(|_| {
            let mut current = v4_answer();
            current.scope.families = EndpointFamilies::Ipv4;
            Box::pin(stream::iter([Ok(current)]))
        }),
    );
    let scope = adopted_scope(EndpointFamilies::Ipv4);
    let mut answers = resolver
        .resolve_endpoints(EndpointQuery {
            address_family: AddressFamily::Ipv4Only,
            selection: EndpointSelection::Refresh(scope.clone()),
            ..query()
        })
        .drive::<TestRuntime>();
    assert_eq!(
        answers
            .next()
            .now_or_never()
            .unwrap()
            .unwrap()
            .unwrap()
            .scope,
        scope
    );
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn pinned_failures_keep_their_scope_and_family() {
    let resolver = FallbackResolver::new(
        source(|_| panic!("pinned fallback must skip the primary")),
        source(|_| {
            Box::pin(stream::iter([
                Ok(failed(EndpointFamilies::Ipv4)),
                Ok(failed(EndpointFamilies::Ipv6)),
            ]))
        }),
    );
    let scope = adopted().selection.scope().unwrap().clone();
    let mut answers = resolver
        .resolve_endpoints(EndpointQuery {
            selection: EndpointSelection::Pinned(scope.clone()),
            ..query()
        })
        .drive::<TestRuntime>();
    for family in [EndpointFamilies::Ipv4, EndpointFamilies::Ipv6] {
        let answer = answers.next().now_or_never().unwrap().unwrap().unwrap();
        assert_eq!(answer.scope, scope);
        assert_eq!(answer.families, family);
        assert!(matches!(
            answer.outcome,
            EndpointOutcome::Failed(AioductError::Timeout)
        ));
    }
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn current_failure_is_immediate_and_does_not_cancel_a_replacement() {
    let (tx, rx) = mpsc::unbounded();
    let rx = Mutex::new(Some(rx));
    let resolver = FallbackResolver::new(
        source(move |_| Box::pin(rx.lock().unwrap().take().unwrap())),
        source(|_| {
            Box::pin(stream::iter([Ok(failed(EndpointFamilies::Ipv4))]).chain(stream::pending()))
        }),
    );
    let mut answers = resolver.resolve_endpoints(adopted()).drive::<TestRuntime>();
    let first = answers
        .next()
        .now_or_never()
        .expect("current failure is ready")
        .unwrap()
        .unwrap();
    assert_eq!(&first.scope, adopted().selection.scope().unwrap());
    assert!(matches!(
        first.outcome,
        EndpointOutcome::Failed(AioductError::Timeout)
    ));
    tx.unbounded_send(Ok(complete_endpoints(vec![
        "192.0.2.2:80".parse().unwrap(),
    ])))
    .unwrap();
    let next = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_ne!(next.scope, first.scope);
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[test]
fn primary_refresh_keeps_scoped_failure_and_still_tries_the_backup() {
    let resolver = FallbackResolver::new(
        source(|_| Box::pin(stream::iter([Ok(failed(EndpointFamilies::Both))]))),
        source(|_| {
            Box::pin(stream::iter([Ok(complete_endpoints(vec![
                "192.0.2.2:80".parse().unwrap(),
            ]))]))
        }),
    );
    let mut scope = v4_answer().scope;
    scope
        .view
        .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
    let mut answers = resolver
        .resolve_endpoints(EndpointQuery {
            selection: EndpointSelection::Refresh(scope.clone()),
            ..query()
        })
        .drive::<TestRuntime>();
    let first = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert_eq!(first.scope, scope);
    assert!(matches!(first.outcome, EndpointOutcome::Failed(_)));
    let next = answers.next().now_or_never().unwrap().unwrap().unwrap();
    assert!(next.scope.view.starts_with_fallback());
    assert!(answers.next().now_or_never().unwrap().is_none());
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
#[test]
fn os_family_filter_emptying_list_is_opaque_error_not_authoritative_empty() {
    smol::block_on(async {
        let ipv4_only = vec!["192.0.2.1:80".parse().unwrap()];
        let initial_v6 = EndpointQuery {
            address_family: AddressFamily::Ipv6Only,
            ..query()
        };
        let mut answers = system_list_answers(ready(Ok(ipv4_only.clone())), initial_v6.clone())
            .drive::<TestRuntime>();
        let error = answers.next().await.unwrap().unwrap_err();
        assert!(matches!(
            error,
            AioductError::Io(source) if source.kind() == io::ErrorKind::AddrNotAvailable
        ));
        assert!(answers.next().await.is_none());

        let pinned_scope = EndpointScope {
            fqdn: None,
            view: EndpointView::default(),
            families: EndpointFamilies::Both,
        };
        let pinned_v6 = EndpointQuery {
            address_family: AddressFamily::Ipv6Only,
            selection: EndpointSelection::Pinned(pinned_scope),
            ..query()
        };
        let mut pinned =
            system_list_answers(ready(Ok(ipv4_only.clone())), pinned_v6).drive::<TestRuntime>();
        let error = pinned.next().await.unwrap().unwrap_err();
        assert!(matches!(
            error,
            AioductError::Io(source) if source.kind() == io::ErrorKind::AddrNotAvailable
        ));

        // An OS primary returning only IPv4 under Ipv6Only must let fallback answer.
        let fallback_v6: SocketAddr = "[2001:db8::1]:80".parse().unwrap();
        let fallback = source(move |_| {
            let mut answer = complete_endpoints(vec![fallback_v6]);
            answer.scope.families = EndpointFamilies::Ipv6;
            answer.families = EndpointFamilies::Ipv6;
            Box::pin(stream::iter([Ok(answer)]))
        });
        let primary = source(move |q| {
            Box::pin(system_list_answers(ready(Ok(ipv4_only.clone())), q).drive::<TestRuntime>())
        });
        let resolver = FallbackResolver::new(primary, fallback);
        let answer = resolver
            .resolve_endpoints(initial_v6.clone())
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        assert!(answer.scope.view.starts_with_fallback());
        assert!(
            matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == [fallback_v6])
        );

        // By contrast, StaticResolver still treats a filtered-to-empty override as explicit.
        let mut static_resolver = StaticResolver::new(None);
        static_resolver.add("service.test".into(), vec!["192.0.2.1:80".parse().unwrap()]);
        let answer = static_resolver
            .resolve_endpoints(initial_v6)
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs.is_empty()));
    });
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
async fn assert_os_filtered_empty_fails(resolver: &dyn Resolve) {
    let query = EndpointQuery {
        host: "127.0.0.1".into(),
        address_family: AddressFamily::Ipv6Only,
        ..query()
    };
    let mut answers = resolver.resolve_endpoints(query).drive::<TestRuntime>();
    let error = answers.next().await.unwrap().unwrap_err();
    assert!(matches!(
        error,
        AioductError::Io(source) if source.kind() == io::ErrorKind::AddrNotAvailable
    ));
    assert!(answers.next().await.is_none());
}

#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
#[test]
fn system_resolver_filtered_empty_is_opaque_error() {
    smol::block_on(assert_os_filtered_empty_fails(&crate::SystemResolver));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn tokio_default_resolver_filtered_empty_is_opaque_error() {
    assert_os_filtered_empty_fails(&super::super::tokio_rt::DefaultResolver).await;
}

#[cfg(feature = "smol")]
#[test]
fn smol_default_resolver_filtered_empty_is_opaque_error() {
    smol::block_on(assert_os_filtered_empty_fails(
        &super::super::smol_rt::DefaultResolver,
    ));
}

#[cfg(feature = "compio")]
#[test]
fn compio_default_resolver_filtered_empty_is_opaque_error() {
    compio_runtime::Runtime::new()
        .unwrap()
        .block_on(assert_os_filtered_empty_fails(
            &super::super::compio_rt::DefaultResolver,
        ));
}

#[test]
fn initial_single_family_negative_does_not_cancel_fallback_before_other_family() {
    smol::block_on(async {
        let fallback_addr: SocketAddr = "192.0.2.2:80".parse().unwrap();
        for negative in [EndpointOutcome::NoData, EndpointOutcome::NxDomain] {
            let mut v6_negative = complete_endpoints(Vec::new());
            v6_negative.families = EndpointFamilies::Ipv6;
            v6_negative.outcome = negative;
            let resolver = FallbackResolver::new(
                ScriptedResolver::new(Arc::new(Mutex::new(vec![
                    v6_negative,
                    failed(EndpointFamilies::Ipv4),
                ]))),
                source(move |_| {
                    Box::pin(stream::iter([Ok(complete_endpoints(vec![fallback_addr]))]))
                }),
            );
            let answers: Vec<_> = resolver
                .resolve_endpoints(query())
                .drive::<TestRuntime>()
                .collect()
                .await;
            assert_eq!(answers.len(), 1);
            let answer = answers.into_iter().next().unwrap().unwrap();
            assert!(answer.scope.view.starts_with_fallback());
            assert!(
                matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == [fallback_addr])
            );
        }

        // When the second family succeeds positively, primary wins and preserves both answers.
        let primary_addr: SocketAddr = "192.0.2.1:80".parse().unwrap();
        let mut v6_nodata = complete_endpoints(Vec::new());
        v6_nodata.families = EndpointFamilies::Ipv6;
        v6_nodata.outcome = EndpointOutcome::NoData;
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(Arc::new(Mutex::new(vec![v6_nodata, v4_answer()]))),
            source(|_| panic!("fallback must not run when primary yields a positive address")),
        );
        let answers: Vec<_> = resolver
            .resolve_endpoints(query())
            .drive::<TestRuntime>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(answers.len(), 2);
        assert!(!answers[0].scope.view.starts_with_fallback());
        assert_eq!(answers[0].scope, answers[1].scope);
        assert!(matches!(answers[0].outcome, EndpointOutcome::NoData));
        assert!(
            matches!(&answers[1].outcome, EndpointOutcome::Addresses(addrs) if addrs == &[primary_addr])
        );
    });
}

#[tokio::test(start_paused = true)]
async fn tokio_initial_partial_negative_still_starts_backup_at_half_deadline() {
    let start = PausedClock.now();
    let end = start + Duration::from_secs(10);
    let fallback_addr: SocketAddr = "192.0.2.2:80".parse().unwrap();
    let resolver = FallbackResolver::new(
        source(|_| {
            let mut v6_nodata = complete_endpoints(Vec::new());
            v6_nodata.families = EndpointFamilies::Ipv6;
            v6_nodata.outcome = EndpointOutcome::NoData;
            Box::pin(stream::iter([Ok(v6_nodata)]).chain(stream::pending()))
        }),
        source(move |_| {
            assert_eq!(PausedClock.now(), start + Duration::from_secs(5));
            Box::pin(stream::iter([Ok(complete_endpoints(vec![fallback_addr]))]))
        }),
    );
    let mut answers = resolver.resolve_with_clock(
        EndpointQuery {
            deadline: Some(end),
            ..query()
        },
        PausedClock,
    );
    assert!(answers.next().now_or_never().is_none());
    time::advance(Duration::from_millis(4999)).await;
    assert!(answers.next().now_or_never().is_none());
    let answer = answers.next().await.unwrap().unwrap();
    assert!(answer.scope.view.starts_with_fallback());
    assert!(
        matches!(answer.outcome, EndpointOutcome::Addresses(addrs) if addrs == [fallback_addr])
    );
    assert!(answers.next().await.is_none());
}

#[test]
fn initial_complete_negative_tries_fallback_and_preserves_negative_if_backup_fails() {
    smol::block_on(async {
        let make_nx = |families| {
            let mut answer = complete_endpoints(Vec::new());
            answer.families = families;
            answer.outcome = EndpointOutcome::NxDomain;
            answer
        };
        let fallback_addr: SocketAddr = "127.0.0.1:80".parse().unwrap();
        let with_hosts_fallback = FallbackResolver::new(
            ScriptedResolver::new(Arc::new(Mutex::new(vec![
                make_nx(EndpointFamilies::Ipv4),
                make_nx(EndpointFamilies::Ipv6),
            ]))),
            source(move |_| Box::pin(stream::iter([Ok(complete_endpoints(vec![fallback_addr]))]))),
        );
        let hit = with_hosts_fallback
            .resolve_endpoints(query())
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        assert!(hit.scope.view.starts_with_fallback());
        assert!(
            matches!(hit.outcome, EndpointOutcome::Addresses(addrs) if addrs == [fallback_addr])
        );

        let both_negative = FallbackResolver::new(
            ScriptedResolver::new(Arc::new(Mutex::new(vec![
                make_nx(EndpointFamilies::Ipv4),
                make_nx(EndpointFamilies::Ipv6),
            ]))),
            source(|_| {
                Box::pin(stream::iter([Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no addresses",
                )
                .into())]))
            }),
        );
        let answers: Vec<_> = both_negative
            .resolve_endpoints(query())
            .drive::<TestRuntime>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(answers.len(), 2);
        assert!(!answers[0].scope.view.starts_with_fallback());
        assert!(matches!(answers[0].outcome, EndpointOutcome::NxDomain));
        assert!(matches!(answers[1].outcome, EndpointOutcome::NxDomain));
    });
}

#[test]
fn initial_lookup_uses_a_complete_fallback_negative_when_primary_fails() {
    let resolver = FallbackResolver::new(
        source(|_| Box::pin(stream::iter([Err(AioductError::Timeout)]))),
        source(|_| {
            let mut answer = complete_endpoints(Vec::new());
            answer.outcome = EndpointOutcome::NoData;
            Box::pin(stream::iter([Ok(answer)]))
        }),
    );
    let mut answers = resolver.resolve_endpoints(query()).drive::<TestRuntime>();
    let answer = smol::block_on(answers.next()).unwrap().unwrap();
    assert!(answer.scope.view.starts_with_fallback());
    assert!(matches!(answer.outcome, EndpointOutcome::NoData));
    assert!(smol::block_on(answers.next()).is_none());
}

#[tokio::test(start_paused = true)]
async fn tokio_initial_lookup_prefers_primary_negative_in_either_arrival_order() {
    for delay in [0, 7] {
        let resolver = FallbackResolver::new(
            source(move |_| {
                Box::pin(stream::once(async move {
                    time::sleep(Duration::from_secs(delay)).await;
                    let mut answer = complete_endpoints(Vec::new());
                    answer.outcome = EndpointOutcome::NxDomain;
                    Ok(answer)
                }))
            }),
            source(|_| {
                let mut answer = complete_endpoints(Vec::new());
                answer.outcome = EndpointOutcome::NoData;
                Box::pin(stream::iter([Ok(answer)]))
            }),
        );
        let mut answers = resolver.resolve_with_clock(
            EndpointQuery {
                deadline: Some(PausedClock.now() + Duration::from_secs(10)),
                ..query()
            },
            PausedClock,
        );
        let answer = answers.next().await.unwrap().unwrap();
        assert!(
            !answer.scope.view.starts_with_fallback(),
            "primary delay: {delay}s"
        );
        assert!(matches!(answer.outcome, EndpointOutcome::NxDomain));
        assert!(answers.next().await.is_none());
    }
}

#[test]
fn primary_refresh_single_family_negative_keeps_backup_until_full_coverage() {
    smol::block_on(async {
        let mut scope = v4_answer().scope;
        scope
            .view
            .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);

        // Partial NoData + Failed(Ipv4) must still let fallback supply a replacement.
        let v6_nodata = no_data(EndpointFamilies::Ipv6);
        let fallback_addr: SocketAddr = "192.0.2.2:80".parse().unwrap();
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(Arc::new(Mutex::new(vec![
                v6_nodata,
                failed(EndpointFamilies::Ipv4),
            ]))),
            source(move |_| Box::pin(stream::iter([Ok(complete_endpoints(vec![fallback_addr]))]))),
        );
        let answers: Vec<_> = resolver
            .resolve_endpoints(EndpointQuery {
                selection: EndpointSelection::Refresh(scope.clone()),
                ..query()
            })
            .drive::<TestRuntime>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(answers.len(), 3);
        assert_eq!(answers[0].scope, scope);
        assert!(matches!(answers[0].outcome, EndpointOutcome::NoData));
        assert_eq!(answers[1].scope, scope);
        assert!(matches!(answers[1].outcome, EndpointOutcome::Failed(_)));
        assert!(answers[2].scope.view.starts_with_fallback());
        assert!(
            matches!(&answers[2].outcome, EndpointOutcome::Addresses(addrs) if addrs == &[fallback_addr])
        );

        // Full-scope authoritative empty on primary cancels backup so it cannot resurrect.
        let v4_nodata = no_data(EndpointFamilies::Ipv4);
        let v6_nodata = no_data(EndpointFamilies::Ipv6);
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(Arc::new(Mutex::new(vec![v6_nodata, v4_nodata]))),
            source(|_| panic!("backup must not resurrect a confirmed empty primary view")),
        );
        let answers: Vec<_> = resolver
            .resolve_endpoints(EndpointQuery {
                selection: EndpointSelection::Refresh(scope.clone()),
                ..query()
            })
            .drive::<TestRuntime>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(answers.len(), 2);
        assert!(answers.iter().all(|a| a.scope == scope));

        // A clean partial refresh of Ipv4Only cancels backup as well.
        let v4_nodata = no_data(EndpointFamilies::Ipv4);
        let resolver = FallbackResolver::new(
            ScriptedResolver::new(Arc::new(Mutex::new(vec![v4_nodata]))),
            source(|_| panic!("clean partial refresh must not switch to backup")),
        );
        let answers: Vec<_> = resolver
            .resolve_endpoints(EndpointQuery {
                address_family: AddressFamily::Ipv4Only,
                selection: EndpointSelection::Refresh(scope.clone()),
                ..query()
            })
            .drive::<TestRuntime>()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].scope, scope);
        assert!(matches!(answers[0].outcome, EndpointOutcome::NoData));
    });
}

#[test]
fn buffered_incomplete_scope_does_not_drop_subsequent_valid_replacement_scope() {
    let addr = "192.0.2.9:80".parse().unwrap();
    for first in [v4_answer(), failed(EndpointFamilies::Ipv4)] {
        let mut joint = complete_endpoints(vec![addr]);
        joint.scope.view = EndpointView::new();
        let mut expected = joint.scope.clone();
        expected
            .view
            .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
        let answers = replacements_after_refresh(vec![first, joint]);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].scope, expected);
        assert_eq!(answers[0].families, EndpointFamilies::Both);
        assert!(
            matches!(&answers[0].outcome, EndpointOutcome::Addresses(addrs) if addrs == &[addr])
        );
    }

    let mut positive = complete_endpoints(vec![addr]);
    positive.scope.view = EndpointView::new();
    positive.families = EndpointFamilies::Ipv4;
    let mut empty = no_data(EndpointFamilies::Ipv6);
    empty.scope = positive.scope.clone();
    let mut expected = positive.scope.clone();
    expected
        .view
        .prepend_branch(ResolutionBranch::Primary, EndpointFamilies::Both);
    let answers = replacements_after_refresh(vec![v4_answer(), positive, empty]);
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0].scope, expected);
    assert_eq!(answers[1].scope, expected);
    assert_eq!(answers[0].families, EndpointFamilies::Ipv4);
    assert_eq!(answers[1].families, EndpointFamilies::Ipv6);
    assert!(matches!(&answers[0].outcome, EndpointOutcome::Addresses(addrs) if addrs == &[addr]));
    assert!(matches!(answers[1].outcome, EndpointOutcome::NoData));
}

#[test]
fn default_clock_runtime_type_id_matches_clock_type() {
    assert_eq!(PausedClock.runtime_type_id(), TypeId::of::<PausedClock>());
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn tokio_runtime_endpoint_and_resolve_plans_advance_cleanly_under_paused_time() {
    use crate::runtime::{Resolve, ResolveRequest, RuntimeCompletion, TokioRuntime};

    // Advance paused Tokio clock ahead of wall clock first so any hidden
    // `std::time::Instant::now()` mismatch would immediately break or busy-spin.
    time::advance(Duration::from_secs(30)).await;

    let start = TokioRuntime::now();
    let end = start + Duration::from_secs(10);
    let fallback_called_at = Arc::new(Mutex::new(None));
    let fallback_called_at_ref = Arc::clone(&fallback_called_at);
    let resolver = FallbackResolver::new(
        source(move |q| {
            assert_eq!(q.deadline, Some(end));
            Box::pin(stream::pending())
        }),
        source(move |q| {
            assert_eq!(q.deadline, Some(end));
            *fallback_called_at_ref.lock().unwrap() = Some(TokioRuntime::now());
            Box::pin(stream::iter([Ok(v4_answer())]))
        }),
    );

    let mut answers = resolver
        .resolve_endpoints(EndpointQuery {
            deadline: Some(end),
            ..query()
        })
        .drive::<TokioRuntime>();
    let first = answers.next().await.unwrap().unwrap();
    assert!(first.scope.view.starts_with_fallback());
    assert_eq!(
        *fallback_called_at.lock().unwrap(),
        Some(start + Duration::from_secs(5))
    );
    assert!(answers.next().await.is_none());

    // Pending `ResolvePlan::drive::<TokioRuntime>()` expires cleanly at the
    // virtual deadline without busy-spinning.
    let resolve_end = TokioRuntime::now() + Duration::from_secs(15);
    let pending_resolver =
        |_req: ResolveRequest| std::future::pending::<Result<Vec<SocketAddr>, AioductError>>();
    let err = pending_resolver
        .resolve(ResolveRequest::new("paused.example", 443).with_deadline(Some(resolve_end)))
        .drive::<TokioRuntime>()
        .await
        .unwrap_err();
    assert!(matches!(err, AioductError::Timeout));
    assert_eq!(TokioRuntime::now(), resolve_end);
}
