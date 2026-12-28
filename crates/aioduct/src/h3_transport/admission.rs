//! Order the first request byte against the driver's observation of GOAWAY.
//! Submitted streams can continue writing while the connection drains.

use std::task::{Context, Poll};

use crate::HttpProtocolError;
use crate::h3_admission::{AdmissionCore, AdmissionRejection, OpeningCore};

#[derive(Clone, Default)]
pub(super) struct Admission(AdmissionCore<HttpProtocolError>);

impl Admission {
    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) async fn closed(self) {
        self.0.closed().await;
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    #[cfg(all(feature = "http3", feature = "rustls"))]
    pub(super) fn goaway_id(&self) -> Option<u64> {
        self.0.goaway_id()
    }

    pub(super) fn opening(&self) -> Opening {
        Opening(self.0.opening())
    }

    pub(super) fn drive(
        &self,
        poll: impl FnOnce() -> (Poll<HttpProtocolError>, Option<u64>),
    ) -> Poll<HttpProtocolError> {
        self.0.drive(poll)
    }

    #[cfg(feature = "__fuzz")]
    pub(super) fn total_listeners(&self) -> usize {
        self.0.total_listeners()
    }
}

pub(super) struct Opening(OpeningCore<HttpProtocolError>);

impl Opening {
    /// The action is one byte-free open or the first QUIC write poll. A waiter
    /// parked for peer credit must also wake when the control stream closes admission.
    pub(super) fn poll<T>(
        &mut self,
        cx: &mut Context<'_>,
        action: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Result<Poll<T>, HttpProtocolError> {
        self.0
            .poll(cx, action)
            .map_err(|rejection| match rejection {
                AdmissionRejection::Goaway { last_stream_id } => {
                    super::error::map_h3_remote_closing(last_stream_id)
                }
                AdmissionRejection::Terminal(cause) => cause,
            })
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    //= references/rfc/rfc9114.txt#section-5.2
    //= type=test
    //# Endpoints MUST NOT initiate new requests or promise new pushes on the
    //# connection after receipt of a GOAWAY frame from the peer.  Clients
    //# MAY establish a new connection to send additional requests.
    #[test]
    fn cancelling_parked_openings_removes_their_goaway_listeners() {
        let admission = Admission::default();
        let mut cx = Context::from_waker(Waker::noop());
        let mut park = |op: &mut Opening| {
            assert!(
                op.poll(&mut cx, |_| Poll::<()>::Pending)
                    .unwrap()
                    .is_pending()
            );
        };
        let mut survivor = admission.opening();
        park(&mut survivor);
        for _ in 0..32 {
            let mut cancelled = admission.opening();
            park(&mut cancelled);
            park(&mut cancelled);
            assert_eq!(admission.0.total_listeners(), 2);
            drop(cancelled);
            assert_eq!(admission.0.total_listeners(), 1);
        }
        assert!(admission.drive(|| (Poll::Pending, Some(4))).is_pending());
        assert!(matches!(
            survivor.poll(&mut cx, |_| -> Poll<()> { panic!("write after GOAWAY") }),
            Err(HttpProtocolError::Http3GoAway {
                last_stream_id: 4,
                ..
            })
        ));
        drop(survivor);
        assert_eq!(admission.0.total_listeners(), 0);
    }
}
