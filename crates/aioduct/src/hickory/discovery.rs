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
        rr::{DNSClass, Name, RData, RecordType, domain::usage::ONION},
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
            let mut types = match discovery.record_types(query.address_family) {
                Ok(types) => types,
                Err(error) => return one_error(error),
            };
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

    fn record_types(&self, family: AddressFamily) -> Result<Vec<RecordType>, AioductError> {
        let mut types = match self.strategy {
            LookupIpStrategy::Ipv4Only => vec![RecordType::A],
            LookupIpStrategy::Ipv6Only => vec![RecordType::AAAA],
            LookupIpStrategy::Ipv4AndIpv6 => vec![RecordType::A, RecordType::AAAA],
            LookupIpStrategy::Ipv6AndIpv4 => vec![RecordType::AAAA, RecordType::A],
            LookupIpStrategy::Ipv4thenIpv6 | LookupIpStrategy::Ipv6thenIpv4 => {
                return Err(AioductError::Unsupported(format!(
                    "Hickory {:?} can skip an address family during endpoint discovery. Use Ipv6AndIpv4 for parallel queries.",
                    self.strategy
                )));
            }
        };
        let requested = EndpointFamilies::from_policy(family);
        types.retain(|ty| requested.contains(record_family(*ty)));
        Ok(types)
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
        let (outcome, valid_until) = self.resolve().await.unwrap_or_else(|error| {
            (
                EndpointOutcome::Failed(AioductError::Other(Box::new(error))),
                None,
            )
        });
        EndpointAnswer {
            scope: self.scope,
            families: record_family(self.record_type),
            outcome,
            valid_until,
        }
    }

    async fn resolve(&self) -> Result<(EndpointOutcome, Option<Instant>), NetError> {
        let mut chain = CnameChain {
            owner: self.name.clone(),
            aliases: Vec::new(),
            valid_until: None,
        };
        loop {
            let error = match self.addresses(&mut chain).await {
                Ok(addresses) => {
                    return Ok((EndpointOutcome::Addresses(addresses), chain.valid_until));
                }
                Err(error) => error,
            };
            let NetError::Dns(DnsError::NoRecordsFound(records)) = &error else {
                return Err(error);
            };
            let Some(soa) = &records.soa else {
                return Err(error);
            };
            if !self.trust_negatives
                || records.query.query_class() != DNSClass::IN
                || records.query.query_type() != self.record_type
                || soa.dns_class != DNSClass::IN
            {
                return Err(error);
            }
            let outcome = match records.response_code {
                ResponseCode::NXDomain => EndpointOutcome::NxDomain,
                ResponseCode::NoError => EndpointOutcome::NoData,
                _ => return Err(error),
            };

            let target = records.query.name();
            // Hickory 0.26 copies the SOA but drops the authority section
            // when it synthesizes NoRecordsFound at its recursion limit.
            // The query can then name an intermediate alias. Apply the SOA
            // check only to a negative for the final name (RFC 2308 §§1–3).
            let terminal = records.authorities.is_some();
            if terminal && !soa.name.zone_of(target) {
                return Err(error);
            }
            while &chain.owner != target {
                chain.follow(&self.resolver, None).await?;
            }
            if terminal {
                // Hickory does not expose its clamped negative cache expiry.
                return Ok((outcome, None));
            }

            // Prove another link and query its target directly. Neither the
            // link budget nor the round deadline restarts on this path.
            chain.follow(&self.resolver, None).await?;
        }
    }

    async fn addresses(&self, chain: &mut CnameChain) -> Result<Vec<SocketAddr>, NetError> {
        let mut lookup = self
            .resolver
            .lookup(chain.owner.clone(), self.record_type)
            .await?;
        chain.limit_expiry(lookup.valid_until());

        loop {
            let addresses: Vec<_> = lookup
                .answers()
                .iter()
                .filter(|record| {
                    record.name == chain.owner
                        && record.dns_class == DNSClass::IN
                        && record.record_type() == self.record_type
                })
                .filter_map(|record| record.data.ip_addr())
                .map(|ip| SocketAddr::new(ip, self.port))
                .collect();
            if !addresses.is_empty() {
                return Ok(addresses);
            }

            chain.follow(&self.resolver, Some(&lookup)).await?;
            if !lookup.answers().iter().any(|record| {
                record.name == chain.owner
                    && (record.record_type() == self.record_type
                        || record.record_type() == RecordType::CNAME)
            }) {
                // The alias may have moved since an address answer was cached.
                lookup = self
                    .resolver
                    .lookup(chain.owner.clone(), self.record_type)
                    .await?;
                chain.limit_expiry(lookup.valid_until());
            }
        }
    }
}

struct CnameChain {
    owner: Name,
    aliases: Vec<Name>,
    valid_until: Option<Instant>,
}

impl CnameChain {
    fn limit_expiry(&mut self, expiry: Instant) {
        self.valid_until = Some(self.valid_until.map_or(expiry, |prior| prior.min(expiry)));
    }

    async fn follow(
        &mut self,
        resolver: &TokioResolver,
        lookup: Option<&Lookup>,
    ) -> Result<(), NetError> {
        if self.aliases.len() >= 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS CNAME chain exceeds eight links",
            )
            .into());
        }

        // A target cache hit or disabled intermediate records can also
        // hide a link on success. Its expiry still limits the address TTL.
        let target = if let Some(lookup) = lookup
            && let Some(target) = self.target(lookup)?
        {
            target
        } else {
            let alias = resolver
                .lookup(self.owner.clone(), RecordType::CNAME)
                .await?;
            if alias.message().metadata.response_code != ResponseCode::NoError {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DNS CNAME response",
                )
                .into());
            }
            let target = self.target(&alias)?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing DNS CNAME link")
            })?;
            self.limit_expiry(alias.valid_until());
            target
        };

        if target == self.owner || self.aliases.contains(&target) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS CNAME loop").into());
        }
        self.aliases
            .push(std::mem::replace(&mut self.owner, target));
        Ok(())
    }

    fn target(&self, lookup: &Lookup) -> io::Result<Option<Name>> {
        let mut target = None;
        for record in lookup.answers() {
            if record.name != self.owner || record.dns_class != DNSClass::IN {
                continue;
            }
            // RFC 1034 §3.6.2 allows only one canonical name for this owner.
            match &record.data {
                RData::CNAME(cname) if target.is_none_or(|name| name == &cname.0) => {
                    target = Some(&cname.0);
                }
                _ if record.record_type().is_dnssec() => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting DNS CNAME records",
                    ));
                }
            }
        }
        Ok(target.cloned())
    }
}

fn one_error(error: AioductError) -> EndpointAnswers {
    Box::pin(stream::iter([Err(error)]))
}

#[cfg(test)]
mod tests;
