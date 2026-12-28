//! Ownership of a one-shot upload before the HTTP/3 request stream has been
//! opened and handed off to the upload and response tasks.

use futures_channel::oneshot;
use http::{Request, request::Parts};

use crate::body::BoxBodySend;

// Keep the channel payload pointer-sized. Allocate the box only on recovery.
pub(super) type ReturnRequest = oneshot::Sender<Box<Request<BoxBodySend>>>;

/// Owns the request head and body without cloning `HeaderMap` until either
/// handed off to the upload task, discarded on invalid-head validation, or
/// returned to `ExchangeFailureContext::finish_opening_failure` for
/// post-synchronization recovery gating.
pub(super) struct OpeningBody {
    head: Option<Parts>,
    body: Option<BoxBodySend>,
    return_to: Option<ReturnRequest>,
}

impl OpeningBody {
    pub(super) fn prepare(request: Request<BoxBodySend>, return_to: Option<ReturnRequest>) -> Self {
        let (head, body) = request.into_parts();
        Self {
            head: Some(head),
            body: Some(body),
            return_to,
        }
    }

    pub(super) fn head(&self) -> Option<&Parts> {
        self.head.as_ref()
    }

    pub(super) fn into_body(mut self) -> Option<BoxBodySend> {
        self.return_to = None;
        self.head = None;
        self.body.take()
    }

    /// Drop the request without returning it (for example when pre-open
    /// header validation or peer `SETTINGS_MAX_FIELD_SECTION_SIZE` rejects
    /// the request head).
    pub(super) fn discard(&mut self) {
        self.return_to = None;
        self.head = None;
        self.body = None;
    }

    fn return_request(&mut self) {
        if let Some(return_to) = self.return_to.take()
            && let (Some(head), Some(body)) = (self.head.take(), self.body.take())
        {
            let _ = return_to.send(Box::new(Request::from_parts(head, body)));
        }
    }
}

impl Drop for OpeningBody {
    fn drop(&mut self) {
        // The owner registry can revoke a parked opening without polling its
        // caller, or an opening can fail before `ControlSync::sync` observes
        // a coalesced `GOAWAY`. The receipt carries the application request
        // alone (no transport owners); `ExchangeFailureContext::finish_opening_failure`
        // applies the single authoritative RFC 9114 §§5.2/5.4 recovery gate
        // after synchronizing with `H3ClientDriver`.
        self.return_request();
    }
}
