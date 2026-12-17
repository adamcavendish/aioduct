//! Ownership of a one-shot upload before h3 has handed the request stream to us.

use std::sync::Arc;

use futures_channel::oneshot;
use http::{Request, request::Parts};

use super::lifecycle::Lifecycle;
use super::quinn_adapter::{Unsent, WriteProgress};
use crate::body::BoxBodySend;
use h3::error::{ConnectionError, StreamError};

// Keep the channel payload pointer-sized. Allocate the box only on recovery.
pub(crate) type ReturnRequest = oneshot::Sender<Box<Request<BoxBodySend>>>;

struct Original {
    head: Parts,
    return_to: ReturnRequest,
    progress: WriteProgress,
    lifecycle: Arc<Lifecycle>,
}

pub(super) struct OpeningBody {
    body: Option<BoxBodySend>,
    original: Option<Original>,
}

impl OpeningBody {
    pub(super) fn prepare(
        request: Request<BoxBodySend>,
        return_to: Option<ReturnRequest>,
        lifecycle: &Arc<Lifecycle>,
        now: fn() -> std::time::Instant,
    ) -> (Request<()>, Self) {
        let (head, body) = request.into_parts();
        let (wire, original) = match return_to {
            None => (Request::from_parts(head, ()), None),
            Some(return_to) => {
                let mut wire = Request::new(());
                *wire.method_mut() = head.method.clone();
                *wire.uri_mut() = head.uri.clone();
                *wire.version_mut() = head.version;
                *wire.headers_mut() = head.headers.clone();
                if let Some(protocol) = head.extensions.get::<h3::ext::Protocol>() {
                    wire.extensions_mut().insert(*protocol);
                }
                (
                    wire,
                    Some(Original {
                        head,
                        return_to,
                        progress: WriteProgress::with_clock(now),
                        lifecycle: lifecycle.clone(),
                    }),
                )
            }
        };
        (
            wire,
            Self {
                body: Some(body),
                original,
            },
        )
    }

    pub(super) fn progress(&self) -> Option<WriteProgress> {
        self.original
            .as_ref()
            .map(|original| original.progress.clone())
    }

    pub(super) fn into_body(mut self) -> BoxBodySend {
        self.original = None;
        self.body
            .take()
            .unwrap_or_else(|| unreachable!("opening owns the upload until handoff"))
    }

    fn return_request(&mut self) {
        if let Some(original) = self.original.take()
            && let Some(body) = self.body.take()
        {
            let _ = original
                .return_to
                .send(Box::new(Request::from_parts(original.head, body)));
        }
    }

    pub(super) fn failed(&mut self, error: StreamError) -> StreamError {
        let (error, proven_unsent) = match error {
            // h3 0.0.8 checks this at send_request entry, before invoking the opener.
            StreamError::RemoteClosing => (StreamError::RemoteClosing, true),
            StreamError::Undefined(source) => match source.downcast::<Unsent>() {
                Ok(witness) => (witness.0, true),
                Err(source) => (StreamError::Undefined(source), false),
            },
            error => (error, false),
        };
        let peer_refused = matches!(error, StreamError::RemoteTerminate { .. });
        if (proven_unsent || peer_refused) && eligible_opening_error(&error) {
            self.return_request();
        }
        // An unrelated close during destruction cannot turn an invalid head
        // or a partially written request into a recoverable opening failure.
        self.original = None;
        error
    }

    pub(super) fn terminated(&mut self, cause: &ConnectionError) {
        //= references/rfc/rfc9114.txt#section-5.4
        //# If a connection terminates without a GOAWAY frame, clients MUST
        //# assume that any request that was sent, whether in whole or in part,
        //# might have been processed.
        if recoverable_close(cause)
            && self
                .original
                .as_ref()
                .is_some_and(|r| r.progress.load() == 0)
        {
            self.return_request();
        }
        self.original = None;
    }
}

pub(super) fn eligible_opening_error(error: &StreamError) -> bool {
    match error {
        StreamError::RemoteClosing => true,
        StreamError::RemoteTerminate { code, .. } => *code == h3::error::Code::H3_REQUEST_REJECTED,
        StreamError::ConnectionError(cause) => recoverable_close(cause),
        _ => false,
    }
}

fn recoverable_close(cause: &ConnectionError) -> bool {
    use h3::quic::ConnectionErrorIncoming;
    match cause {
        ConnectionError::Timeout => true,
        ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose { error_code }) => {
            *error_code != h3::error::Code::H3_VERSION_FALLBACK.value()
        }
        ConnectionError::Remote(ConnectionErrorIncoming::Undefined(e)) => {
            e.is::<quinn::ConnectionError>()
        }
        _ => super::request::is_h3_no_error_equivalent(cause),
    }
}

impl Drop for OpeningBody {
    fn drop(&mut self) {
        // The owner registry can revoke a parked opening without polling its
        // caller. Only its own write counter, after its last poll, can attest
        // to zero bytes. The receipt carries the application request alone.
        if let Some(cause) = self.original.as_ref().and_then(|r| r.lifecycle.cause()) {
            self.terminated(&cause);
        }
    }
}
