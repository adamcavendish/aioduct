use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use futures_util::{StreamExt, stream};
use hickory_resolver::{
    TokioResolver,
    config::{LookupIpStrategy, ResolverConfig, ResolverOpts},
    lookup::Lookup,
    net::{DnsError, NetError},
    proto::{
        op::ResponseCode,
        rr::{Name, RData, RecordType, domain::usage::ONION},
    },
};

use crate::{
    AddressFamily, AioductError, EndpointAnswer, EndpointAnswers, EndpointFamilies,
    EndpointOutcome, EndpointQuery, EndpointScope, EndpointSelection, EndpointView,
    runtime::endpoint_resolution::with_deadline,
};

pub(super) struct Discovery {
    view: EndpointView,
    search: Vec<Name>,
    ndots: usize,
    strategy: LookupIpStrategy,
    trust_negatives: bool,
}

impl Discovery {
    pub(super) fn new(config: &ResolverConfig, options: &ResolverOpts) -> Self {
        let search = config
            .domain()
            .filter(|domain| !config.search().contains(domain))
            .into_iter()
            .chain(config.search())
            .cloned()
            .collect();
        Self {
            view: EndpointView::new(),
            search,
            ndots: options.ndots,
            strategy: options.ip_strategy,
            // A lookup does not expose which server answered. Accept negatives
            // only when this view trusts them across its configured servers.
            trust_negatives: !config.name_servers().is_empty()
                && config
                    .name_servers()
                    .iter()
                    .all(|server| server.trust_negative_responses),
        }
    }

    pub(super) fn resolve(
        self: &Arc<Self>,
        resolver: Arc<TokioResolver>,
        query: EndpointQuery,
    ) -> EndpointAnswers {
        let discovery = self.clone();
        let deadline = query.deadline;
        let lookup = async move {
            let names = match discovery.names(&query) {
                Ok(names) => names,
                Err(error) => return one_error(error),
            };
            let previous = query
                .selection
                .scope()
                .filter(|scope| scope.view == discovery.view);
            let mut types = discovery.record_types(query.address_family);
            if let Some(scope) = previous {
                types.retain(|ty| scope.families.contains(record_family(*ty)));
            }
            if types.is_empty() {
                return one_error(
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "the client and resolver address-family policies do not overlap",
                    )
                    .into(),
                );
            }

            // A partial refresh keeps the full coverage of the selected name.
            let families = previous.map_or_else(
                || {
                    if types.len() == 1 {
                        record_family(types[0])
                    } else {
                        EndpointFamilies::Both
                    }
                },
                |scope| scope.families,
            );
            let mut last_error = None;
            let unambiguous = names.len() == 1;
            for name in names {
                let mut answers = discovery.for_name(&resolver, name, query.port, &types, families);
                if unambiguous {
                    return answers;
                }
                let mut early = Vec::new();
                while let Some(answer) = answers.next().await {
                    match answer {
                        Ok(answer) if matches!(answer.outcome, EndpointOutcome::Addresses(_)) => {
                            // A search candidate gets both families or neither.
                            return Box::pin(
                                stream::iter(std::iter::once(Ok(answer)).chain(early))
                                    .chain(answers),
                            ) as EndpointAnswers;
                        }
                        answer => early.push(answer),
                    }
                }
                for answer in early {
                    match answer {
                        Err(error)
                        | Ok(EndpointAnswer {
                            outcome: EndpointOutcome::Failed(error),
                            ..
                        }) => last_error = Some(error),
                        _ => {}
                    }
                }
            }
            one_error(last_error.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no endpoint search name resolved",
                )
                .into()
            }))
        };
        with_deadline(deadline, Box::pin(stream::once(lookup).flatten()))
    }

    fn names(&self, query: &EndpointQuery) -> Result<Vec<Name>, AioductError> {
        if let Some(scope) = query.selection.scope()
            && scope.view == self.view
            && let Some(fqdn) = &scope.fqdn
        {
            return Ok(vec![
                fqdn.parse()
                    .map_err(|error| AioductError::Other(Box::new(error)))?,
            ]);
        }
        if matches!(query.selection, EndpointSelection::Pinned(_)) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "unavailable pinned DNS scope",
            )
            .into());
        }
        let name: Name = query
            .host
            .parse()
            .map_err(|error| AioductError::Other(Box::new(error)))?;
        let mut absolute = name.clone();
        absolute.set_fqdn(true);
        if name.is_fqdn()
            || ONION.zone_of(&name)
                && name
                    .trim_to(2)
                    .iter()
                    .next()
                    .is_some_and(|label| label.len() == 56)
        {
            return Ok(vec![absolute]);
        }
        // Match Hickory's search stack. Duplicate suffixes retain their last
        // occurrence so ordinary lookups and discovery select the same service.
        let raw_first = name.num_labels() as usize > self.ndots || name.is_localhost();
        let mut names = Vec::with_capacity(self.search.len() + 1);
        if !raw_first {
            names.push(absolute.clone());
        }
        for suffix in self.search.iter().rev() {
            let Ok(mut candidate) = name.clone().append_domain(suffix) else {
                continue;
            };
            candidate.set_fqdn(true);
            if !names.contains(&candidate) {
                names.push(candidate);
            }
        }
        if raw_first {
            names.push(absolute);
        }
        names.reverse();
        Ok(names)
    }

    fn record_types(&self, family: AddressFamily) -> Vec<RecordType> {
        use LookupIpStrategy::*;
        use RecordType::{A, AAAA};

        let types: &[_] = match self.strategy {
            Ipv4Only => &[A],
            Ipv6Only => &[AAAA],
            Ipv4AndIpv6 | Ipv4thenIpv6 => &[A, AAAA],
            _ => &[AAAA, A],
        };
        types
            .iter()
            .copied()
            .filter(|ty| {
                (*ty == A && family != AddressFamily::Ipv6Only)
                    || (*ty == AAAA && family != AddressFamily::Ipv4Only)
            })
            .collect()
    }

    fn for_name(
        &self,
        resolver: &Arc<TokioResolver>,
        name: Name,
        port: u16,
        types: &[RecordType],
        families: EndpointFamilies,
    ) -> EndpointAnswers {
        let scope = EndpointScope {
            fqdn: Some(name.to_ascii().to_ascii_lowercase()),
            view: self.view.clone(),
            families,
        };
        let queries: Vec<_> = types
            .iter()
            .map(|ty| DnsQuery {
                scope: scope.clone(),
                name: name.clone(),
                record_type: *ty,
                resolver: resolver.clone(),
                port,
                trust_negatives: self.trust_negatives,
            })
            .collect();
        if matches!(
            self.strategy,
            LookupIpStrategy::Ipv4thenIpv6 | LookupIpStrategy::Ipv6thenIpv4
        ) {
            return Box::pin(stream::unfold(queries.into_iter(), |mut queries| async {
                let answer = queries.next()?.lookup().await;
                if matches!(answer.outcome, EndpointOutcome::Addresses(_)) {
                    return Some((Ok(answer), Vec::new().into_iter()));
                }
                Some((Ok(answer), queries))
            }));
        }
        Box::pin(
            stream::iter(queries)
                .map(DnsQuery::lookup)
                .buffer_unordered(2)
                .map(Ok),
        )
    }
}

fn record_family(record_type: RecordType) -> EndpointFamilies {
    if record_type == RecordType::A {
        EndpointFamilies::Ipv4
    } else {
        EndpointFamilies::Ipv6
    }
}

struct DnsQuery {
    scope: EndpointScope,
    name: Name,
    record_type: RecordType,
    resolver: Arc<TokioResolver>,
    port: u16,
    trust_negatives: bool,
}

impl DnsQuery {
    async fn lookup(self) -> EndpointAnswer {
        let families = record_family(self.record_type);
        let (outcome, valid_until) = match self
            .resolver
            .lookup(self.name.clone(), self.record_type)
            .await
        {
            Ok(lookup) => match self.positive_addresses(lookup).await {
                Ok((addresses, expiry)) => (EndpointOutcome::Addresses(addresses), Some(expiry)),
                Err(error) => (EndpointOutcome::Failed(error), None),
            },
            Err(error) => (self.negative_or_error(error), None),
        };
        EndpointAnswer {
            scope: self.scope,
            families,
            outcome,
            valid_until,
        }
    }

    async fn positive_addresses(
        &self,
        mut lookup: Lookup,
    ) -> Result<(Vec<SocketAddr>, Instant), AioductError> {
        let mut owner = self.name.clone();
        let mut expiry = lookup.valid_until();

        // A followed CNAME can return the target's Lookup. Keep the original
        // scope and cap the expiry by the proven links from that name.
        for _ in 0..8 {
            let addresses: Vec<_> = lookup
                .answers()
                .iter()
                .filter(|record| record.name == owner && record.record_type() == self.record_type)
                .filter_map(|record| record.data.ip_addr())
                .map(|ip| SocketAddr::new(ip, self.port))
                .collect();
            if !addresses.is_empty() {
                return Ok((addresses, expiry));
            }

            let target = match cname_target(&lookup, &owner) {
                Some(target) => target,
                None => {
                    // Hickory can omit the alias when intermediate records are
                    // disabled or a recursive target hits the cache. Query the
                    // missing link so the target's TTL cannot extend the alias.
                    let alias = self
                        .resolver
                        .lookup(owner.clone(), RecordType::CNAME)
                        .await
                        .map_err(|error| AioductError::Other(Box::new(error)))?;
                    expiry = expiry.min(alias.valid_until());
                    cname_target(&alias, &owner).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "DNS address is missing its CNAME link",
                        )
                    })?
                }
            };

            if !lookup.answers().iter().any(|record| {
                record.name == target
                    && (record.record_type() == self.record_type
                        || record.record_type() == RecordType::CNAME)
            }) {
                // The alias may have moved since an address answer was cached.
                lookup = self
                    .resolver
                    .lookup(target.clone(), self.record_type)
                    .await
                    .map_err(|error| AioductError::Other(Box::new(error)))?;
                expiry = expiry.min(lookup.valid_until());
            }
            owner = target;
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS CNAME chain exceeds the lookup depth",
        )
        .into())
    }

    fn negative_or_error(&self, error: NetError) -> EndpointOutcome {
        if self.trust_negatives
            && let NetError::Dns(DnsError::NoRecordsFound(records)) = &error
            && records.query.name() == &self.name
            && records.query.query_type() == self.record_type
            && records
                .soa
                .as_ref()
                .is_some_and(|soa| soa.name.zone_of(&self.name))
        {
            // Hickory does not expose the clamped expiry of its negative cache
            // entry. Let the caller use its recheck interval for these answers.
            match records.response_code {
                ResponseCode::NXDomain => return EndpointOutcome::NxDomain,
                ResponseCode::NoError => return EndpointOutcome::NoData,
                _ => {}
            }
        }
        EndpointOutcome::Failed(AioductError::Other(Box::new(error)))
    }
}

fn cname_target(lookup: &Lookup, owner: &Name) -> Option<Name> {
    lookup
        .answers()
        .iter()
        .filter(|record| &record.name == owner)
        .find_map(|record| match &record.data {
            RData::CNAME(target) => Some(target.0.clone()),
            _ => None,
        })
}

fn one_error(error: AioductError) -> EndpointAnswers {
    Box::pin(stream::iter([Err(error)]))
}

#[cfg(test)]
mod tests;
