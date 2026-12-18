//! Report changes per family before the lookup folds its errors into one outcome.

#![forbid(unsafe_code)]

use super::{Membership, RoundId};
use crate::observer::EndpointEventKind;
use crate::{EndpointDiscoveryErrorKind, EndpointFamilies, EndpointOutcome};

#[derive(Clone, Copy)]
pub(crate) enum RefreshStep {
    Published,
    Finished { timed_out: bool },
}

#[derive(Default)]
pub(crate) struct RefreshFailures {
    ipv4: Option<EndpointDiscoveryErrorKind>,
    ipv6: Option<EndpointDiscoveryErrorKind>,
}

impl RefreshFailures {
    pub(crate) fn update(
        &mut self,
        table: &Membership,
        id: RoundId,
        step: RefreshStep,
    ) -> [Option<EndpointEventKind>; 2] {
        [
            (EndpointFamilies::Ipv4, &mut self.ipv4),
            (EndpointFamilies::Ipv6, &mut self.ipv6),
        ]
        .map(|(family, failure)| {
            let next = table.refresh_result(id, family, step)?.err();
            if *failure == next {
                return None;
            }
            *failure = next;
            Some(match next {
                Some(error) => EndpointEventKind::RefreshFailed { family, error },
                None => EndpointEventKind::RefreshRecovered { family },
            })
        })
    }
}

impl Membership {
    // Report only the selected scope. A confirmation can be published
    // early, but a replacement scope can still supersede a failure. Read
    // each family's cause before finish folds them into one request error.
    pub(super) fn refresh_result(
        &self,
        id: RoundId,
        family: EndpointFamilies,
        step: RefreshStep,
    ) -> Option<Result<(), EndpointDiscoveryErrorKind>> {
        let round = self.round.as_ref()?;
        if self.id != id {
            return None;
        }
        if round.confirmed.covers(family) {
            return Some(Ok(()));
        }
        let RefreshStep::Finished { timed_out } = step else {
            return None;
        };
        let source = round.scopes.get(round.current.unwrap_or(0));
        if !round.requested.contains(family)
            || source.is_some_and(|s| !s.answers.scope.families.contains(family))
        {
            return None;
        }
        if let Some(item) = source.and_then(|s| {
            s.answers
                .pending
                .iter()
                .find(|item| item.answer.families.contains(family))
        }) {
            return Some(match &item.answer.outcome {
                EndpointOutcome::Failed(error) => Err(EndpointDiscoveryErrorKind::classify(error)),
                // A conflicting or incomplete name-wide denial cannot
                // establish this family's absence.
                EndpointOutcome::NxDomain => Err(EndpointDiscoveryErrorKind::Transient),
                // A cold lookup can buffer a valid empty answer when
                // another family fails. The service still has no usable view.
                EndpointOutcome::NoData | EndpointOutcome::Addresses(_) => Ok(()),
            });
        }
        Some(Err(match &round.error {
            Some(error) => EndpointDiscoveryErrorKind::classify(error),
            None if timed_out => EndpointDiscoveryErrorKind::Timeout,
            None => EndpointDiscoveryErrorKind::Transient,
        }))
    }
}
