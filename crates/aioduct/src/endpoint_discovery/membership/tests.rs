use std::io::ErrorKind;
use std::net::SocketAddrV6;
use std::time::Duration;

use futures_util::StreamExt;
use smol::block_on;

use super::*;
use crate::EndpointFamilies::{Both, Ipv4, Ipv6};
use crate::EndpointOutcome::{Addresses, Failed, NoData, NxDomain};
use crate::observer::EndpointEventKind;
use crate::runtime::resolve_plan::TestRuntime;
use crate::{
    EndpointDiscoveryErrorKind, EndpointQuery, EndpointView, FallbackResolver, Resolve,
    StaticResolver,
};

fn table() -> Membership {
    Membership::new(AddressFamily::Any, None).unwrap()
}

fn scope(families: EndpointFamilies) -> EndpointScope {
    EndpointScope {
        fqdn: Some("infer.svc.test.".to_owned()),
        view: EndpointView::default(),
        families,
    }
}

fn answer(
    scope: &EndpointScope,
    families: EndpointFamilies,
    outcome: EndpointOutcome,
) -> EndpointAnswer {
    EndpointAnswer {
        scope: scope.clone(),
        families,
        outcome,
        ttl: None,
    }
}

fn v4(n: u8) -> SocketAddr {
    ([192, 0, 2, n], 443).into()
}

fn v6(n: u16) -> SocketAddr {
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, n], 443).into()
}

fn addresses(table: &Membership) -> Vec<SocketAddr> {
    table
        .members()
        .iter()
        .map(|member| member.address)
        .collect()
}

fn publish(table: &mut Membership, now: MonoTime, answer: EndpointAnswer) {
    let id = table.begin(Both, None);
    assert_eq!(table.observe(id, now, Ok(answer)), Publication::Published);
    table.finish(id).unwrap();
}

fn dual(now: MonoTime) -> Membership {
    let mut table = table();
    publish(
        &mut table,
        now,
        answer(&scope(Both), Both, Addresses(vec![v4(1), v6(1)])),
    );
    table
}

#[test]
fn reorder_and_duplicates_preserve_position_but_readding_an_address_changes_generation() {
    let mut table = table();
    let now = MonoTime::ZERO;
    let update = |addrs| answer(&scope(Ipv4), Ipv4, Addresses(addrs));
    publish(&mut table, now, update(vec![v4(1), v4(2), v4(1)]));
    let first = table.members().to_vec();
    assert_eq!(addresses(&table), [v4(1), v4(2)]);
    publish(&mut table, now, update(vec![v4(2), v4(1)]));
    assert_eq!(table.members(), first);
    publish(&mut table, now, update(vec![v4(3), v4(1)]));
    assert_eq!(addresses(&table), [v4(1), v4(3)]);
    assert_eq!(table.members()[0], first[0]);
    publish(&mut table, now, update(vec![v4(2), v4(1)]));
    assert_eq!(table.members()[0], first[0]);
    assert_ne!(table.members()[1].generation, first[1].generation);
}

#[test]
fn normalization_preserves_scope_and_port_and_coalesces_mapped_addresses() {
    let now = MonoTime::ZERO;
    let mut table = table();
    let link = |flow, zone| {
        SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            80,
            flow,
            zone,
        ))
    };
    let mapped = "[::ffff:192.0.2.1]:443".parse().unwrap();
    let other_port = "192.0.2.1:8443".parse().unwrap();
    let addrs = vec![
        link(9, 2),
        link(10, 3),
        link(0, 2),
        mapped,
        v4(1),
        other_port,
    ];
    publish(
        &mut table,
        now,
        answer(&scope(Both), Both, Addresses(addrs)),
    );
    assert_eq!(
        addresses(&table),
        [link(0, 2), link(0, 3), v4(1), other_port]
    );
    let original = table.members()[2].generation;
    publish(&mut table, now, answer(&scope(Both), Ipv4, NoData));
    assert_eq!(addresses(&table), [link(0, 2), link(0, 3), v4(1)]);
    assert_eq!(table.members()[2].generation, original);
    publish(&mut table, now, answer(&scope(Both), Ipv6, NoData));
    assert!(table.members().is_empty());
}

#[test]
fn a_partial_a_refresh_does_not_turn_a_mapped_aaaa_into_an_a_record() {
    let now = MonoTime::ZERO;
    let mut table = table();
    let mapped = "[::ffff:192.0.2.1]:443".parse().unwrap();
    let joint = || answer(&scope(Both), Both, Addresses(vec![mapped, v4(2)]));
    publish(&mut table, now, joint());
    let initial = table.members().to_vec();
    let id = table.begin(Ipv4, None);
    assert_eq!(table.observe(id, now, Ok(joint())), Publication::Published);
    assert_eq!(table.finish(id).unwrap().retry, None);
    assert_eq!(table.members(), initial);
    publish(&mut table, now, answer(&scope(Both), Ipv6, NoData));
    assert_eq!(addresses(&table), [v4(2)]);
}

#[test]
fn bound_family_filters_before_publication_without_fabricating_empty_evidence() {
    let now = MonoTime::ZERO;
    let local = Some(v4(3).ip());
    assert!(matches!(
        Membership::new(AddressFamily::Ipv6Only, local),
        Err(AioductError::IncompatibleAddressFamily)
    ));
    let mut table = Membership::new(AddressFamily::PreferIpv6, local).unwrap();
    let initial = answer(&scope(Both), Both, Addresses(vec![v4(1), v6(1)]));
    publish(&mut table, now, initial);
    let first = table.members().to_vec();
    assert_eq!(addresses(&table), [v4(1)]);
    let id = table.begin(Both, None);
    let filtered = answer(&scope(Both), Both, Addresses(vec![v6(2)]));
    assert_eq!(table.observe(id, now, Ok(filtered)), Publication::Ignored);
    let result = table.finish(id).unwrap();
    assert!(matches!(
        result.failure,
        Some(AioductError::NoAvailableEndpoints {
            reason: NoEndpointsReason::AddressFamilyMismatch
        })
    ));
    assert_eq!(table.members(), first);
    assert_eq!(result.retry, Some(Ipv4));
}

#[test]
fn unscoped_errors_and_omitted_families_never_renew_or_remove_addresses() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let first = table.members().to_vec();
    for error in [
        Some(AioductError::Timeout),
        Some(AioductError::Io(ErrorKind::ConnectionReset.into())),
        None,
    ] {
        let id = table.begin(Both, None);
        let failed = error.is_some();
        if let Some(error) = error {
            table.observe(id, now.plus(Duration::from_secs(300)), Err(error));
        }
        let result = table.finish(id).unwrap();
        assert_eq!(result.failure.is_some(), failed);
        assert_eq!(result.retry, Some(Both));
        assert_eq!(table.members(), first);
        assert_eq!(table.view.ipv4.unwrap().received_at, now);
        assert_eq!(table.view.ipv6.unwrap().received_at, now);
    }
}

#[test]
fn name_errors_with_missing_failed_or_positive_siblings_never_revoke_the_name() {
    for reverse in [false, true] {
        for positive in [true, false] {
            let now = MonoTime::ZERO;
            let mut table = dual(now);
            let original = table.members().to_vec();
            let id = table.begin(Both, None);
            let ipv4 = if positive {
                Addresses(vec![v4(2)])
            } else {
                Failed(AioductError::Timeout)
            };
            let mut replies = [
                answer(&scope(Both), Ipv4, ipv4),
                answer(&scope(Both), Ipv6, NxDomain),
            ];
            if reverse {
                replies.reverse();
            }
            for reply in replies {
                table.observe(id, now.plus(Duration::from_secs(60)), Ok(reply));
                assert!(table.members().contains(&original[1]));
                assert_eq!(table.members().len(), 2);
            }
            let result = table.finish(id).unwrap();
            assert_eq!(result.retry, Some(Both));
            assert_eq!(table.view.ipv6.unwrap().received_at, now);
            if positive {
                assert!(addresses(&table).contains(&v4(2)));
                assert!(result.failure.is_none());
            } else {
                assert_eq!(table.members(), original);
                assert_eq!(table.view.ipv4.unwrap().received_at, now);
                assert!(matches!(result.failure, Some(AioductError::Timeout)));
            }
        }
    }
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let id = table.begin(Ipv4, None);
    table.observe(id, now, Ok(answer(&scope(Both), Ipv4, NxDomain)));
    assert_eq!(table.finish(id).unwrap().retry, Some(Both));
    assert_eq!(addresses(&table), [v4(1), v6(1)]);
}

#[test]
fn name_wide_withdrawal_requires_negative_coverage_in_one_round() {
    let now = MonoTime::ZERO;
    for reverse in [false, true] {
        let mut table = dual(now);
        for family in [Ipv4, Ipv6] {
            let id = table.begin(Both, None);
            table.observe(id, now, Ok(answer(&scope(Both), family, NxDomain)));
            assert_eq!(table.finish(id).unwrap().retry, Some(Both));
            assert_eq!(addresses(&table), [v4(1), v6(1)]);
        }
        let id = table.begin(Both, None);
        let mut replies = [
            answer(&scope(Both), Ipv4, NxDomain),
            answer(&scope(Both), Ipv6, NoData),
        ];
        if reverse {
            replies.reverse();
        }
        for reply in replies {
            table.observe(id, now, Ok(reply));
        }
        assert_eq!(table.finish(id).unwrap().retry, None);
        assert_eq!(table.selection(), EndpointSelection::Pinned(scope(Both)));
        assert!(table.members().is_empty());
    }
}

#[test]
fn nodata_and_zero_ttl_are_family_local_and_do_not_reset_unanswered_expiry() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let id = table.begin(Both, None);
    let mut reply = answer(&scope(Both), Ipv4, Addresses(vec![v4(2)]));
    reply.ttl = Some(Duration::ZERO);
    assert_eq!(table.observe(id, now, Ok(reply)), Publication::Published);
    assert_eq!(table.finish(id).unwrap().retry, Some(Ipv6));
    let later = now.plus(Duration::from_secs(10));
    publish(&mut table, later, answer(&scope(Both), Ipv6, NoData));
    assert_eq!(addresses(&table), [v4(2)]);
    assert_eq!(
        table.view.ipv4.unwrap(),
        Confirmation {
            received_at: now,
            valid_until: Some(now)
        }
    );
    assert_eq!(table.view.ipv6.unwrap().received_at, later);
}

#[test]
fn a_confirmed_empty_view_is_pinned_until_that_scope_recovers() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let original = table.members()[0];
    let current = scope(Both);
    let mut other = scope(Ipv4);
    other.view = EndpointView::new();
    let replacement = || answer(&other, Ipv4, Addresses(vec![v4(2)]));
    let id = table.begin(Both, None);
    table.observe(id, now, Ok(answer(&current, Both, Addresses(vec![]))));
    assert_eq!(
        table.selection(),
        EndpointSelection::Pinned(current.clone())
    );
    assert_eq!(
        table.observe(id, now, Ok(replacement())),
        Publication::Ignored
    );
    table.finish(id).unwrap();
    let id = table.begin(Both, None);
    table.observe(
        id,
        now,
        Ok(answer(&current, Both, Failed(AioductError::Timeout))),
    );
    assert_eq!(
        table.observe(id, now, Ok(replacement())),
        Publication::Ignored
    );
    table.finish(id).unwrap();
    assert!(table.members().is_empty());
    assert_eq!(
        table.selection(),
        EndpointSelection::Pinned(current.clone())
    );
    publish(
        &mut table,
        now,
        answer(&current, Ipv4, Addresses(vec![v4(1)])),
    );
    assert_eq!(table.selection(), EndpointSelection::Refresh(current));
    assert_ne!(table.members()[0].generation, original.generation);
    publish(&mut table, now, replacement());
    assert_eq!(addresses(&table), [v4(2)]);
}

#[test]
fn a_complete_replacement_is_atomic_and_old_scope_cannot_return_in_that_round() {
    let now = MonoTime::ZERO;
    let current = scope(Both);
    let mut other = current.clone();
    other.view = EndpointView::new();
    let mut table = dual(now);
    let id = table.begin(Both, None);
    let first = answer(&other, Ipv4, Addresses(vec![v4(2)]));
    assert_eq!(table.observe(id, now, Ok(first)), Publication::Pending);
    assert_eq!(addresses(&table), [v4(1), v6(1)]);
    let later = now.plus(Duration::from_secs(2));
    assert_eq!(
        table.observe(id, later, Ok(answer(&other, Ipv6, NoData))),
        Publication::Published
    );
    assert_eq!(table.view.ipv4.unwrap().received_at, now);
    assert_eq!(table.view.ipv6.unwrap().received_at, later);
    assert_eq!(addresses(&table), [v4(2)]);
    for outcome in [Addresses(vec![v4(1)]), NxDomain] {
        assert_eq!(
            table.observe(id, later, Ok(answer(&current, Both, outcome))),
            Publication::Ignored
        );
    }
    assert_eq!(table.finish(id).unwrap().retry, None);
    assert_eq!(table.selection(), EndpointSelection::Refresh(other));
}

#[test]
fn a_partial_refresh_allows_a_complete_single_stack_replacement_on_the_other_family() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let id = table.begin(Ipv4, None);
    let mut other = scope(Ipv6);
    other.view = EndpointView::new();
    let replacement = answer(&other, Ipv6, Addresses(vec![v6(9)]));
    assert_eq!(
        table.observe(id, now, Ok(replacement)),
        Publication::Published
    );
    assert_eq!(table.finish(id).unwrap().retry, None);
    assert_eq!(table.selection(), EndpointSelection::Refresh(other));
    assert_eq!(addresses(&table), [v6(9)]);
    assert!(table.view.ipv4.is_none());
}

#[test]
fn foreign_negatives_incomplete_candidates_and_conflicts_never_mix_scopes() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let original = table.members().to_vec();
    let mut one = scope(Both);
    one.view = EndpointView::new();
    let mut two = one.clone();
    two.fqdn = Some("infer.other.test.".into());
    let mut three = one.clone();
    three.view = EndpointView::new();
    let id = table.begin(Both, None);
    for reply in [
        answer(&scope(Ipv4), Ipv4, NxDomain),
        answer(&one, Ipv4, Addresses(vec![v4(8)])),
        answer(&two, Ipv6, NoData),
        answer(&three, Ipv6, NoData),
        answer(&one, Ipv6, NxDomain),
        answer(&two, Ipv4, Failed(AioductError::Timeout)),
        answer(&three, Both, Addresses(vec![v4(7)])),
    ] {
        table.observe(id, now, Ok(reply));
        assert_eq!(table.members(), original);
    }
    let id = table.begin(Both, None);
    table.observe(id, now, Ok(answer(&one, Ipv6, NoData)));
    table.observe(id, now, Ok(answer(&two, Both, NxDomain)));
    assert_eq!(table.members(), original);
    assert_eq!(table.selection(), EndpointSelection::Refresh(scope(Both)));
}

#[test]
fn expired_finished_and_superseded_rounds_cannot_publish_or_finish_the_current_round() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let late = || Ok(answer(&scope(Both), Both, Addresses(vec![v4(2)])));
    let first = table.begin(Both, None);
    let second = table.begin(Both, Some(now));
    assert_eq!(table.observe(first, now, late()), Publication::Ignored);
    assert!(table.finish(first).is_none());
    assert_eq!(table.observe(second, now, late()), Publication::Ignored);
    table.finish(second).unwrap();
    assert_eq!(table.observe(second, now, late()), Publication::Ignored);
    assert_eq!(addresses(&table), [v4(1), v6(1)]);
}

#[test]
fn empty_current_view_pins_only_the_families_the_client_can_use() {
    let now = MonoTime::ZERO;
    let current = scope(Both);
    for (family, local, allowed, addr) in [
        (AddressFamily::Ipv4Only, None, Ipv4, v4(1)),
        (AddressFamily::Ipv6Only, None, Ipv6, v6(1)),
        (AddressFamily::Any, Some(v4(2).ip()), Ipv4, v4(1)),
    ] {
        for empty in [Addresses(vec![]), NoData] {
            let mut table = Membership::new(family, local).unwrap();
            publish(
                &mut table,
                now,
                answer(&current, Both, Addresses(vec![addr])),
            );
            let mut other = scope(allowed);
            other.view = EndpointView::new();
            let late = || answer(&other, allowed, Addresses(vec![addr]));
            let id = table.begin(allowed, None);
            let cleared = answer(&current, allowed, empty);
            assert_eq!(table.observe(id, now, Ok(cleared)), Publication::Published);
            assert_eq!(table.observe(id, now, Ok(late())), Publication::Ignored);
            assert_eq!(table.finish(id).unwrap().retry, None);
            assert!(table.members().is_empty());
            assert_eq!(
                table.selection(),
                EndpointSelection::Pinned(current.clone())
            );
            let id = table.begin(allowed, None);
            assert_eq!(table.observe(id, now, Ok(late())), Publication::Ignored);
            let recovered = answer(&current, allowed, Addresses(vec![addr]));
            assert_eq!(
                table.observe(id, now, Ok(recovered)),
                Publication::Published
            );
            table.finish(id).unwrap();
            assert_eq!(
                table.selection(),
                EndpointSelection::Refresh(current.clone())
            );
        }
    }
}

#[test]
fn a_single_stack_client_accepts_empty_data_but_needs_full_scope_for_nxdomain() {
    let now = MonoTime::ZERO;
    let current = scope(Both);
    let mut table = Membership::new(AddressFamily::Ipv4Only, None).unwrap();
    let nx = || answer(&current, Ipv4, NxDomain);
    let id = table.begin(Ipv4, None);
    assert_eq!(table.observe(id, now, Ok(nx())), Publication::Pending);
    assert_eq!(table.finish(id).unwrap().retry, Some(Ipv4));
    assert_eq!(table.selection(), EndpointSelection::Initial);
    publish(&mut table, now, answer(&current, Both, Addresses(vec![])));
    assert_eq!(
        table.selection(),
        EndpointSelection::Pinned(current.clone())
    );
    publish(
        &mut table,
        now,
        answer(&current, Ipv4, Addresses(vec![v4(1)])),
    );
    let id = table.begin(Ipv4, None);
    assert_eq!(table.observe(id, now, Ok(nx())), Publication::Pending);
    assert_eq!(table.finish(id).unwrap().retry, Some(Ipv4));
    assert_eq!(addresses(&table), [v4(1)]);
}

#[test]
fn an_a_only_refresh_cannot_pin_an_unconfirmed_aaaa_family() {
    let now = MonoTime::ZERO;
    let current = scope(Both);
    let mut table = table();
    publish(
        &mut table,
        now,
        answer(&current, Ipv4, Addresses(vec![v4(1)])),
    );
    let id = table.begin(Ipv4, None);
    table.observe(id, now, Ok(answer(&current, Ipv4, NoData)));
    table.finish(id).unwrap();
    assert!(table.members().is_empty());
    assert_eq!(table.selection(), EndpointSelection::Refresh(current));
}

#[test]
fn fallback_resolver_cannot_revive_a_view_after_the_current_source_confirmed_empty() {
    block_on(async {
        let mut table = table();
        let now = MonoTime::ZERO;
        let source = |addresses| {
            let mut resolver = StaticResolver::new(None);
            resolver.add("infer.test".into(), addresses);
            resolver
        };
        let initial = FallbackResolver::new(StaticResolver::new(None), source(vec![v4(1)]));
        let query = |selection| EndpointQuery {
            host: "infer.test".into(),
            port: 80,
            address_family: AddressFamily::Any,
            selection,
            timeout: None,
        };
        let answer = initial
            .resolve_endpoints(query(table.selection()))
            .drive::<TestRuntime>()
            .next()
            .await
            .unwrap()
            .unwrap();
        let current = answer.scope.clone();
        publish(&mut table, now, answer);
        let resolver = FallbackResolver::new(source(vec![v4(2)]), source(vec![]));
        let mut stream = resolver
            .resolve_endpoints(query(table.selection()))
            .drive::<TestRuntime>();
        let id = table.begin(Both, None);
        let first = stream.next().await.unwrap();
        assert_eq!(table.observe(id, now, first), Publication::Published);
        assert_eq!(
            table.selection(),
            EndpointSelection::Pinned(current.clone())
        );
        let second = stream.next().await.unwrap();
        assert_eq!(table.observe(id, now, second), Publication::Ignored);
        assert!(stream.next().await.is_none());
        assert!(table.members().is_empty());
        assert_eq!(table.selection(), EndpointSelection::Pinned(current));
    });
}

#[test]
fn a_pinned_round_cannot_switch_until_the_next_lookup() {
    let mut table = table();
    let now = MonoTime::ZERO;
    let current = scope(Ipv4);
    publish(&mut table, now, answer(&current, Ipv4, NxDomain));
    assert_eq!(
        table.selection(),
        EndpointSelection::Pinned(current.clone())
    );
    let id = table.begin(Both, None);
    table.observe(id, now, Ok(answer(&current, Ipv4, Addresses(vec![v4(1)]))));
    let mut other = current.clone();
    other.view = EndpointView::new();
    let replacement = || answer(&other, Ipv4, Addresses(vec![v4(2)]));
    assert_eq!(
        table.observe(id, now, Ok(replacement())),
        Publication::Ignored
    );
    assert_eq!(addresses(&table), [v4(1)]);
    publish(&mut table, now, replacement());
    assert_eq!(addresses(&table), [v4(2)]);
}

#[test]
fn a_mapped_address_in_a_joint_answer_obeys_the_effective_ipv4_policy() {
    let mut table = Membership::new(AddressFamily::Ipv4Only, None).unwrap();
    let addr = "[::ffff:192.0.2.1]:443".parse().unwrap();
    publish(
        &mut table,
        MonoTime::ZERO,
        answer(&scope(Both), Both, Addresses(vec![addr])),
    );
    assert_eq!(addresses(&table), [v4(1)]);
}

#[test]
fn failure_before_first_positive_preserves_the_error_without_confirming_that_family() {
    let now = MonoTime::ZERO;
    for first in [Failed(AioductError::Timeout), NxDomain] {
        let failed = matches!(first, Failed(_));
        let mut table = table();
        let id = table.begin(Both, None);
        table.observe(id, now, Ok(answer(&scope(Both), Ipv6, first)));
        assert_eq!(table.selection(), EndpointSelection::Initial);
        let later = now.plus(Duration::from_secs(1));
        table.observe(
            id,
            later,
            Ok(answer(&scope(Both), Ipv4, Addresses(vec![v4(1)]))),
        );
        assert_eq!(addresses(&table), [v4(1)]);
        assert!(table.view.ipv6.is_none());
        assert_eq!(table.view.ipv4.unwrap().received_at, later);
        let result = table.finish(id).unwrap();
        assert_eq!(result.retry, Some(if failed { Ipv6 } else { Both }));
        assert_eq!(result.failure.is_some(), failed);
    }
}

#[test]
fn an_unscoped_failure_cannot_outlive_a_complete_address_set() {
    let mut table = table();
    let now = MonoTime::ZERO;
    let id = table.begin(Both, None);
    table.observe(id, now, Err(AioductError::Timeout));
    table.observe(
        id,
        now,
        Ok(answer(&scope(Both), Both, Addresses(vec![v4(1)]))),
    );
    let result = table.finish(id).unwrap();
    assert!(result.retry.is_none());
    assert!(result.failure.is_none());
    assert_eq!(addresses(&table), [v4(1)]);
}

#[test]
fn a_late_oversized_scope_cannot_reopen_a_retired_source() {
    let now = MonoTime::ZERO;
    let mut table = table();
    let a = scope(Ipv4);
    publish(&mut table, now, answer(&a, Ipv4, Addresses(vec![v4(1)])));
    let mut b = scope(Both);
    b.view = EndpointView::new();
    let id = table.begin(Both, None);
    table.observe(id, now, Ok(answer(&b, Both, Addresses(vec![v4(2)]))));
    let stale = answer(&scope(Both), Both, Addresses(vec![v4(1)]));
    assert_eq!(table.observe(id, now, Ok(stale)), Publication::Ignored);
    assert_eq!(addresses(&table), [v4(2)]);
}

#[test]
fn static_and_fallback_sources_apply_the_transport_family_to_mapped_addresses() {
    block_on(async {
        let mut primary = StaticResolver::new(None);
        primary.add(
            "infer.test".into(),
            vec!["[::ffff:192.0.2.1]:8443".parse().unwrap()],
        );
        let mut backup = StaticResolver::new(None);
        backup.add("infer.test".into(), vec![v4(9), v6(9)]);
        let resolver = FallbackResolver::new(primary, backup);
        for (family, expected) in [
            (AddressFamily::Ipv4Only, "192.0.2.1:8443".parse().unwrap()),
            (AddressFamily::Ipv6Only, v6(9)),
        ] {
            let mut table = Membership::new(family, None).unwrap();
            let mut answers = resolver
                .resolve_endpoints(EndpointQuery {
                    host: "infer.test".into(),
                    port: 80,
                    address_family: family,
                    selection: table.selection(),
                    timeout: None,
                })
                .drive::<TestRuntime>();
            let id = table.begin(Both, None);
            while let Some(item) = answers.next().await {
                table.observe(id, MonoTime::ZERO, item);
            }
            assert_eq!(addresses(&table), [expected]);
        }
    });
}

#[test]
fn expiry_before_any_usable_answer_retains_the_cold_lookup_timeout() {
    let now = MonoTime::ZERO;
    let mut table = table();
    let id = table.begin(Both, Some(now));
    assert_eq!(
        table.observe(id, now, Err(AioductError::Timeout)),
        Publication::Ignored
    );
    let result = table.finish(id).unwrap();
    assert!(matches!(result.failure, Some(AioductError::Timeout)));
    assert_eq!(result.retry, Some(Both));
    assert_eq!(table.selection(), EndpointSelection::Initial);
}

#[test]
fn zero_ttl_and_backoff_do_not_move_the_stale_cutoff() {
    let now = MonoTime::ZERO;
    let config = crate::ClientSideLoadBalancingConfig::default()
        .min_refresh_interval(Duration::from_secs(2))
        .max_stale(Duration::from_millis(500));
    let mut schedule = Schedule::default();
    let mut table = table();
    let mut a = answer(&scope(Ipv4), Ipv4, Addresses(vec![v4(1)]));
    a.ttl = Some(Duration::ZERO);
    publish(&mut table, now, a);
    schedule.last_start = Some(now);
    assert_eq!(
        schedule.next(&table, &config, now),
        NextRefresh::Sleep(Duration::from_secs(2))
    );
    let cutoff = now.plus(Duration::from_millis(500));
    assert_eq!(
        table
            .eligible(cutoff.minus(Duration::from_nanos(1)), &config)
            .count(),
        1
    );
    assert_eq!(table.eligible(cutoff, &config).count(), 0);
    let start = now.plus(Duration::from_secs(2));
    assert_eq!(
        schedule.next(&table, &config, start),
        NextRefresh::Start(Ipv4)
    );
    let id = table.begin(Ipv4, None);
    table.observe(id, start, Err(AioductError::Timeout));
    let mut jitter = crate::core::entropy::SplitMix64::new(1);
    schedule.finish(&table.finish(id).unwrap(), start, || jitter.next_u64());
    assert_eq!(table.eligible(start, &config).count(), 0);
    assert_eq!(table.eligible(start, &Default::default()).count(), 1);
    assert_eq!(table.members()[0].generation, 1);
}

#[test]
fn schedules_and_expires_sources_independently_including_mapped_addresses() {
    let now = MonoTime::ZERO;
    let mut table = table();
    let config = crate::ClientSideLoadBalancingConfig::default().max_stale(Duration::ZERO);
    let id = table.begin(Both, None);
    let mut a = answer(&scope(Both), Ipv4, Addresses(vec![v4(1), v4(2)]));
    let due = now.plus(Duration::from_secs(2));
    a.ttl = Some(Duration::from_secs(2));
    table.observe(id, now, Ok(a));
    let mapped = "[::ffff:192.0.2.1]:443".parse().unwrap();
    table.observe(
        id,
        now,
        Ok(answer(&scope(Both), Ipv6, Addresses(vec![mapped, v6(1)]))),
    );
    let mut schedule = Schedule::default();
    let mut jitter = crate::core::entropy::SplitMix64::new(2);
    schedule.finish(&table.finish(id).unwrap(), now, || jitter.next_u64());
    assert_eq!(
        schedule.next(&table, &config, due),
        NextRefresh::Start(Ipv4)
    );
    assert_eq!(
        table
            .eligible(due, &config)
            .map(|m| m.address)
            .collect::<Vec<_>>(),
        [v4(1), v6(1)]
    );
    let later = now.plus(Duration::from_secs(5));
    assert_eq!(
        schedule.next(&table, &config, later),
        NextRefresh::Start(Both)
    );
    assert_eq!(table.eligible(later, &config).count(), 0);
    assert_eq!(
        table
            .freshness(&config)
            .map(|(_, end)| end)
            .collect::<Vec<_>>(),
        [later, due, later]
    );
}

#[test]
fn refresh_reports_only_the_selected_families_and_distinguishes_partial_deadlines() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let id = table.begin(Ipv4, None);
    let mut foreign = scope(Both);
    foreign.view = EndpointView::new();
    table.observe(
        id,
        now,
        Ok(answer(&foreign, Ipv4, Failed(AioductError::Timeout))),
    );
    table.observe(id, now, Ok(answer(&scope(Both), Ipv4, NxDomain)));
    let finished = RefreshStep::Finished { timed_out: false };
    assert_eq!(table.refresh_result(id, Ipv4, RefreshStep::Published), None);
    assert_eq!(
        table.refresh_result(id, Ipv4, finished),
        Some(Err(EndpointDiscoveryErrorKind::Transient))
    );
    assert_eq!(table.refresh_result(id, Ipv6, finished), None);

    let next = table.begin(Both, Some(now.plus(Duration::from_secs(1))));
    table.observe(next, now, Ok(answer(&scope(Both), Ipv4, NoData)));
    let timeout = RefreshStep::Finished { timed_out: true };
    assert_eq!(table.refresh_result(id, Ipv4, timeout), None);
    assert_eq!(table.refresh_result(next, Ipv4, timeout), Some(Ok(())));
    assert_eq!(
        table.refresh_result(next, Ipv6, timeout),
        Some(Err(EndpointDiscoveryErrorKind::Timeout))
    );
}

#[test]
fn refresh_changes_deduplicate_failures_and_recover_each_family_once() {
    let mut table = table();
    let mut failures = RefreshFailures::default();
    let finished = RefreshStep::Finished { timed_out: true };
    let first = table.begin(Both, None);
    assert_eq!(
        failures.update(&table, first, finished),
        [Ipv4, Ipv6].map(|family| {
            Some(EndpointEventKind::RefreshFailed {
                family,
                error: EndpointDiscoveryErrorKind::Timeout,
            })
        })
    );
    table.finish(first);
    let second = table.begin(Both, None);
    assert_eq!(failures.update(&table, second, finished), [None, None]);
    table.finish(second);
    let id = table.begin(Both, None);
    for (family, address, index) in [(Ipv6, v6(1), 1), (Ipv4, v4(1), 0)] {
        table.observe(
            id,
            MonoTime::ZERO,
            Ok(answer(&scope(Both), family, Addresses(vec![address]))),
        );
        let mut expected = [None, None];
        expected[index] = Some(EndpointEventKind::RefreshRecovered { family });
        assert_eq!(
            failures.update(&table, id, RefreshStep::Published),
            expected
        );
    }
    assert_eq!(failures.update(&table, id, finished), [None, None]);
}

#[test]
fn scoped_negative_conflicts_retry_together_with_bounded_backoff() {
    let now = MonoTime::ZERO;
    let mut table = dual(now);
    let config = Default::default();
    let mut schedule = Schedule::default();
    let mut jitter = crate::core::entropy::SplitMix64::new(3);
    let mut start = now;
    for round in 0..10 {
        let id = table.begin(Ipv4, None);
        table.observe(id, start, Ok(answer(&scope(Both), Ipv4, NxDomain)));
        schedule.finish(&table.finish(id).unwrap(), start, || jitter.next_u64());
        let NextRefresh::Sleep(delay) = schedule.next(&table, &config, start) else {
            panic!("expected retry delay")
        };
        let ceiling = Duration::from_secs((2 << round).min(30));
        assert!((ceiling / 2..=ceiling).contains(&delay));
        start = start.plus(delay);
        assert_eq!(
            schedule.next(&table, &config, start),
            NextRefresh::Start(Both)
        );
    }
    let id = table.begin(Both, None);
    table.observe(id, start, Ok(answer(&scope(Both), Both, NoData)));
    schedule.finish(&table.finish(id).unwrap(), start, || jitter.next_u64());
    assert!(table.confirmed_empty());
    assert_eq!(
        schedule.next(&table, &config, start),
        NextRefresh::Sleep(Duration::from_secs(5))
    );
}

#[test]
fn retry_backoff_uses_explicit_jitter_deterministically() {
    let now = MonoTime::ZERO;
    let config = Default::default();

    // Jitter == 0 pins delay at exact half-ceiling (1000 ms on first failure).
    let mut table_min = dual(now);
    let mut schedule_min = Schedule::default();
    let id = table_min.begin(Ipv4, None);
    table_min.observe(id, now, Err(AioductError::Timeout));
    schedule_min.finish(&table_min.finish(id).unwrap(), now, || 0);
    assert_eq!(
        schedule_min.next(&table_min, &config, now),
        NextRefresh::Sleep(Duration::from_millis(1000))
    );

    // Jitter == half_ceiling - 1 pins delay at ceiling - 1 ms (1999 ms).
    let mut table_max = dual(now);
    let mut schedule_max = Schedule::default();
    let id = table_max.begin(Ipv4, None);
    table_max.observe(id, now, Err(AioductError::Timeout));
    schedule_max.finish(&table_max.finish(id).unwrap(), now, || 999);
    assert_eq!(
        schedule_max.next(&table_max, &config, now),
        NextRefresh::Sleep(Duration::from_millis(1999))
    );

    // Dual-family conflict uses the larger of the two per-family jitter draws.
    let mut table_both = dual(now);
    let mut schedule_both = Schedule::default();
    let id = table_both.begin(Ipv4, None);
    table_both.observe(id, now, Ok(answer(&scope(Both), Ipv4, NxDomain)));
    let mut draws = [100u64, 750u64].into_iter();
    schedule_both.finish(&table_both.finish(id).unwrap(), now, || {
        draws.next().unwrap()
    });
    assert_eq!(
        schedule_both.next(&table_both, &config, now),
        NextRefresh::Sleep(Duration::from_millis(1750))
    );
}

#[test]
fn buffered_replacement_anchors_ttl_at_each_answers_receipt_time() {
    let t0 = MonoTime::ZERO;
    let mut table = dual(t0);
    let mut other = scope(Both);
    other.view = EndpointView::new();

    let id = table.begin(Both, None);
    let mut a = answer(&other, Ipv4, Addresses(vec![v4(9)]));
    a.ttl = Some(Duration::from_secs(10));
    assert_eq!(table.observe(id, t0, Ok(a)), Publication::Pending);

    let t1 = t0.plus(Duration::from_secs(4));
    let mut aaaa = answer(&other, Ipv6, NoData);
    aaaa.ttl = Some(Duration::from_secs(20));
    assert_eq!(table.observe(id, t1, Ok(aaaa)), Publication::Published);

    assert_eq!(
        table.view.ipv4,
        Some(Confirmation {
            received_at: t0,
            valid_until: Some(t0.plus(Duration::from_secs(10))),
        })
    );
    assert_eq!(
        table.view.ipv6,
        Some(Confirmation {
            received_at: t1,
            valid_until: Some(t1.plus(Duration::from_secs(20))),
        })
    );
}

#[test]
fn duration_max_refresh_interval_and_max_stale_saturate_without_dropping_members() {
    let now = MonoTime::ZERO;
    let config = crate::ClientSideLoadBalancingConfig::default()
        .refresh_interval(Duration::MAX)
        .max_stale(Duration::MAX);
    let mut table = table();
    // Answer with `ttl: None` exercises `config.refresh_interval == Duration::MAX`
    // directly without `min_refresh_interval` masking it.
    let no_ttl = answer(&scope(Ipv4), Ipv4, Addresses(vec![v4(1)]));
    publish(&mut table, now, no_ttl);

    // 1. From `MonoTime::ZERO`, `refresh_interval = Duration::MAX` and
    //    `max_stale = Duration::MAX` stay representable on 96-bit `MonoTime`
    //    instead of overflowing and dropping members.
    let far_later = now.plus(Duration::from_secs(86_400 * 365));
    assert_eq!(table.eligible(far_later, &config).count(), 1);
    let expected_due = now.saturating_add(Duration::MAX);
    let expected_cutoff = expected_due.saturating_add(Duration::MAX);
    assert_eq!(
        table.admissions(&config).collect::<Vec<_>>(),
        vec![(&table.members()[0], Some(expected_cutoff))]
    );

    let mut schedule = Schedule::default();
    schedule.last_start = Some(now);
    assert_eq!(
        schedule.next(&table, &config, now),
        NextRefresh::Sleep(Duration::MAX)
    );

    // 2. Near `MonoTime::MAX`, `refresh_interval` and `max_stale` both saturate
    //    cleanly to `MonoTime::MAX` without panicking or dropping members.
    let near_max = MonoTime::MAX.minus(Duration::from_secs(1));
    let mut max_table = table;
    let near_no_ttl = answer(&scope(Ipv4), Ipv4, Addresses(vec![v4(1)]));
    publish(&mut max_table, near_max, near_no_ttl);
    assert_eq!(max_table.eligible(near_max, &config).count(), 1);
    assert_eq!(
        max_table.admissions(&config).collect::<Vec<_>>(),
        vec![(&max_table.members()[0], Some(MonoTime::MAX))]
    );

    // 3. `min_refresh_interval(Duration::MAX)` also saturates cleanly without
    //    dropping members or panicking.
    let min_max_config = crate::ClientSideLoadBalancingConfig::default()
        .min_refresh_interval(Duration::MAX)
        .max_stale(Duration::MAX);
    let mut min_table = self::table();
    let mut short_ttl = answer(&scope(Ipv4), Ipv4, Addresses(vec![v4(1)]));
    short_ttl.ttl = Some(Duration::from_secs(5));
    publish(&mut min_table, now, short_ttl);
    let mut min_schedule = Schedule::default();
    min_schedule.last_start = Some(now);
    assert_eq!(
        min_schedule.next(&min_table, &min_max_config, now),
        NextRefresh::Sleep(Duration::MAX)
    );
}
