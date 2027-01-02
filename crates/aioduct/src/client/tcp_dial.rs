//! TCP candidate dispatch for both execution modes. Keep the runtime's
//! spawning and connector bounds at the I/O boundary.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};

use http::Uri;

use super::{ConnectionDeadline, HttpEngineInner};
use crate::AioductError;
#[cfg(feature = "tower")]
use crate::connector::ConnectInfo;
use crate::happy_eyeballs::AttemptStart;
use crate::io::{PollRead, PollWrite};
use crate::mode::{ExecutionMode, LocalMode, SendMode};
use crate::observer::{ConnectAttemptObserver, ConnectionObservationOwner, TransportKind};
use crate::pool::{
    ActiveReservation, BalancedDial, Candidate, DialCandidates, DialObservation, PooledConnection,
};
use crate::runtime::transport::{DialTicket, connect_local, connect_send};
use crate::runtime::{
    ConnectorLocal, ConnectorSend, RuntimeCompletion, RuntimeLocal, RuntimePoll, SocketConfig,
};

type DialedCandidate<Stream, BoxBody> = (Stream, Candidate<PooledConnection<BoxBody>>);
pub(crate) type DialCandidate<Stream, BoxBody> = (DialedCandidate<Stream, BoxBody>, SocketAddr);

pub(crate) struct TcpDialEndpoint<'a, C, M: ExecutionMode> {
    connector: &'a C,
    #[cfg(feature = "tower")]
    tower_connector: Option<&'a M::TowerConnectorSlot>,
    local: Option<IpAddr>,
    #[cfg(not(feature = "tower"))]
    _mode: std::marker::PhantomData<M>,
}

impl<C, M: ExecutionMode> Copy for TcpDialEndpoint<'_, C, M> {}
impl<C, M: ExecutionMode> Clone for TcpDialEndpoint<'_, C, M> {
    fn clone(&self) -> Self {
        *self
    }
}

/// Mode-specific TCP dialing and disposal hooks for [`HttpEngineInner`].
pub(crate) trait TcpMode<R, C>: ExecutionMode {
    type Stream: PollRead + PollWrite + SocketConfig + Unpin + 'static;

    fn spawn_disposal(observe: DialObservation<PooledConnection<Self::BoxBody>>);

    fn connect(
        connector: &C,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> impl Future<Output = io::Result<Self::Stream>>;

    #[cfg(feature = "tower")]
    fn connect_layered(
        slot: &Self::TowerConnectorSlot,
        info: ConnectInfo,
    ) -> impl Future<Output = io::Result<Self::Stream>>;

    fn dial_tcp_raw(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        _uri: &Uri,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        async move {
            #[cfg(feature = "tower")]
            if let Some(slot) = endpoint.tower_connector {
                return Self::connect_layered(
                    slot,
                    ConnectInfo::new(_uri.clone(), addr, local, ticket),
                )
                .await;
            }
            Self::connect(endpoint.connector, addr, local, ticket).await
        }
    }

    fn start_candidate(
        dials: &DialCandidates<PooledConnection<Self::BoxBody>>,
    ) -> impl Future<Output = io::Result<(Candidate<PooledConnection<Self::BoxBody>>, DialTicket)>>
    where
        R: RuntimeCompletion,
    {
        async move {
            let (candidate, ticket, observe) = dials.start::<R>().await?;
            Self::spawn_disposal(observe);
            Ok((candidate, ticket))
        }
    }

    fn dial_candidate_stream(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        direct_uri: Option<&Uri>,
        candidate: Candidate<PooledConnection<Self::BoxBody>>,
        ticket: DialTicket,
        addr: SocketAddr,
        started: AttemptStart,
    ) -> impl Future<Output = Result<DialedCandidate<Self::Stream, Self::BoxBody>, AioductError>>
    {
        async move {
            let ticket = ticket.with_start(started);
            let stream = if let Some(uri) = direct_uri {
                Self::dial_tcp_raw(endpoint, uri, addr, endpoint.local, ticket)
                    .await
                    .map_err(|error| AioductError::from(error).with_remote_addr(addr))?
            } else {
                Self::connect(endpoint.connector, addr, endpoint.local, ticket).await?
            };
            Ok((stream, candidate))
        }
    }

    fn dial_candidates_mode(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        dials: &DialCandidates<PooledConnection<Self::BoxBody>>,
        addrs: &[SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&ConnectionObservationOwner>,
    ) -> impl Future<Output = Result<DialCandidate<Self::Stream, Self::BoxBody>, AioductError>>;

    fn dial_balanced_mode(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        dials: &mut DialCandidates<PooledConnection<Self::BoxBody>>,
        active: &mut ActiveReservation<Self::BoxBody>,
        deadline: ConnectionDeadline,
        uri: &Uri,
        observation: Option<&ConnectionObservationOwner>,
    ) -> impl Future<Output = Result<BalancedDial<Self::BoxBody, Self::Stream>, AioductError>>;
}

impl<R: RuntimePoll, C: ConnectorSend> TcpMode<R, C> for SendMode {
    type Stream = C::Stream;

    fn spawn_disposal(observe: DialObservation<PooledConnection<Self::BoxBody>>) {
        R::spawn_send(observe.run());
    }

    fn connect(
        connector: &C,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        connect_send::<R, C>(connector, addr, local, ticket)
    }

    #[cfg(feature = "tower")]
    fn connect_layered(
        slot: &Self::TowerConnectorSlot,
        info: ConnectInfo,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        slot.get::<C>().connect(info)
    }

    async fn dial_candidates_mode(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        dials: &DialCandidates<PooledConnection<Self::BoxBody>>,
        addrs: &[SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&ConnectionObservationOwner>,
    ) -> Result<DialCandidate<Self::Stream, Self::BoxBody>, AioductError> {
        crate::happy_eyeballs::race_send::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            observation.map(|o| o as &dyn ConnectAttemptObserver),
            || <Self as TcpMode<R, C>>::start_candidate(dials),
            |(candidate, ticket), addr, started| {
                <Self as TcpMode<R, C>>::dial_candidate_stream(
                    endpoint, direct_uri, candidate, ticket, addr, started,
                )
            },
        )
        .await
    }

    async fn dial_balanced_mode(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        dials: &mut DialCandidates<PooledConnection<Self::BoxBody>>,
        active: &mut ActiveReservation<Self::BoxBody>,
        deadline: ConnectionDeadline,
        uri: &Uri,
        observation: Option<&ConnectionObservationOwner>,
    ) -> Result<BalancedDial<Self::BoxBody, Self::Stream>, AioductError> {
        dials
            .race_send::<R, _, _>(
                active,
                deadline,
                observation.map(|o| o as &dyn ConnectAttemptObserver),
                <Self as TcpMode<R, C>>::spawn_disposal,
                |addr, ticket| {
                    <Self as TcpMode<R, C>>::dial_tcp_raw(
                        endpoint,
                        uri,
                        addr,
                        endpoint.local,
                        ticket,
                    )
                },
                #[cfg(test)]
                |_, _, _| {},
            )
            .await
    }
}

impl<R: RuntimeLocal, C: ConnectorLocal + Clone> TcpMode<R, C> for LocalMode {
    type Stream = C::Stream;

    fn spawn_disposal(observe: DialObservation<PooledConnection<Self::BoxBody>>) {
        R::spawn_local(observe.run());
    }

    fn connect(
        connector: &C,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        connect_local::<R, C>(connector, addr, local, ticket)
    }

    #[cfg(feature = "tower")]
    fn connect_layered(
        slot: &Self::TowerConnectorSlot,
        info: ConnectInfo,
    ) -> impl Future<Output = io::Result<Self::Stream>> {
        slot.get::<C>().connect(info)
    }

    async fn dial_candidates_mode(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        dials: &DialCandidates<PooledConnection<Self::BoxBody>>,
        addrs: &[SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&ConnectionObservationOwner>,
    ) -> Result<DialCandidate<Self::Stream, Self::BoxBody>, AioductError> {
        crate::happy_eyeballs::race::<R, _, _, _, _>(
            addrs,
            TransportKind::Tcp,
            observation.map(|o| o as &dyn ConnectAttemptObserver),
            || <Self as TcpMode<R, C>>::start_candidate(dials),
            |(candidate, ticket), addr, started| {
                <Self as TcpMode<R, C>>::dial_candidate_stream(
                    endpoint, direct_uri, candidate, ticket, addr, started,
                )
            },
        )
        .await
    }

    async fn dial_balanced_mode(
        endpoint: TcpDialEndpoint<'_, C, Self>,
        dials: &mut DialCandidates<PooledConnection<Self::BoxBody>>,
        active: &mut ActiveReservation<Self::BoxBody>,
        deadline: ConnectionDeadline,
        uri: &Uri,
        observation: Option<&ConnectionObservationOwner>,
    ) -> Result<BalancedDial<Self::BoxBody, Self::Stream>, AioductError> {
        dials
            .race::<R, _, _>(
                active,
                deadline,
                observation.map(|o| o as &dyn ConnectAttemptObserver),
                <Self as TcpMode<R, C>>::spawn_disposal,
                |addr, ticket| {
                    <Self as TcpMode<R, C>>::dial_tcp_raw(
                        endpoint,
                        uri,
                        addr,
                        endpoint.local,
                        ticket,
                    )
                },
                #[cfg(test)]
                |_, _, _| {},
            )
            .await
    }
}

impl<R: RuntimeCompletion, C, M: ExecutionMode> HttpEngineInner<R, C, M> {
    fn tcp_dial_endpoint(&self) -> TcpDialEndpoint<'_, C, M> {
        TcpDialEndpoint {
            connector: &self.connector,
            #[cfg(feature = "tower")]
            tower_connector: self.tower_connector.as_ref(),
            local: self.core.local_address,
            #[cfg(not(feature = "tower"))]
            _mode: std::marker::PhantomData,
        }
    }

    /// Every direct candidate uses the configured layer. Proxy hops keep
    /// their own connector and must not expose the target URI to the layer.
    pub(super) async fn dial_candidates(
        &self,
        dials: &DialCandidates<PooledConnection<M::BoxBody>>,
        addrs: &[SocketAddr],
        direct_uri: Option<&Uri>,
        observation: Option<&ConnectionObservationOwner>,
    ) -> Result<DialCandidate<M::Stream, M::BoxBody>, AioductError>
    where
        M: TcpMode<R, C>,
    {
        M::dial_candidates_mode(
            self.tcp_dial_endpoint(),
            dials,
            addrs,
            direct_uri,
            observation,
        )
        .await
    }

    pub(crate) async fn dial_balanced(
        &self,
        dials: &mut DialCandidates<PooledConnection<M::BoxBody>>,
        active: &mut ActiveReservation<M::BoxBody>,
        deadline: ConnectionDeadline,
        uri: &Uri,
        observation: Option<&ConnectionObservationOwner>,
    ) -> Result<BalancedDial<M::BoxBody, M::Stream>, AioductError>
    where
        M: TcpMode<R, C>,
    {
        M::dial_balanced_mode(
            self.tcp_dial_endpoint(),
            dials,
            active,
            deadline,
            uri,
            observation,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn dial_tcp(
        &self,
        _uri: &Uri,
        addr: SocketAddr,
        local: Option<IpAddr>,
        ticket: DialTicket,
    ) -> io::Result<M::Stream>
    where
        M: TcpMode<R, C>,
    {
        M::dial_tcp_raw(self.tcp_dial_endpoint(), _uri, addr, local, ticket).await
    }
}
