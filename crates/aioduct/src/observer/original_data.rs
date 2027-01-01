use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};

use super::continuation::OriginalDataTarget;

pin_project_lite::pin_project! {
    /// Counts original DATA before decoding, without clocks or callbacks.
    pub struct OriginalDataBody<B> {
        #[pin]
        inner: B,
        total: u64,
        target: OriginalDataTarget,
    }
}

impl<B> OriginalDataBody<B> {
    pub(super) fn new(inner: B, target: OriginalDataTarget) -> Self {
        Self {
            inner,
            total: 0,
            target,
        }
    }
}

impl<B: Body<Data = Bytes>> Body for OriginalDataBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.project();
        let result = this.inner.poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &result
            && let Some(data) = frame.data_ref()
        {
            *this.total = this.total.saturating_add(data.len() as u64);
            // Single-writer invariant: Each OriginalDataBody instance exclusively owns
            // write access to its observation's original_data_bytes counter. The counter
            // is read after body completion in ObservationInner::emit_finish().
            this.target.record(*this.total);
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
