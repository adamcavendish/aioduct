use std::cell::OnceCell;
use std::future::poll_fn;
use std::pin::Pin;
use std::rc::Rc;

use futures_channel::mpsc;
use futures_core::Stream;

use crate::body::BoxBodyLocal;
use crate::runtime::RuntimeLocal;

use super::H1Return;

/// Shared deferred return path for HTTP/1.1 `LocalMode` responses.
///
/// Mirrors [`SendH1Returns`](super::SendH1Returns) on the single-threaded local
/// runtime: a single lazy worker task per engine drains exchanges whose upload
/// or Hyper driver still needs polling after the response body ends, while
/// already-ready and EOF-ready exchanges return synchronously without spawning.
#[derive(Clone, Default)]
pub struct LocalH1Returns(Rc<OnceCell<mpsc::UnboundedSender<H1Return<BoxBodyLocal>>>>);

impl LocalH1Returns {
    pub(super) fn sender<R: RuntimeLocal>(&self) -> mpsc::UnboundedSender<H1Return<BoxBodyLocal>> {
        self.0
            .get_or_init(|| {
                let (send, mut recv) = mpsc::unbounded::<H1Return<BoxBodyLocal>>();
                R::spawn_local(async move {
                    while let Some(exchange) = poll_fn(|cx| Pin::new(&mut recv).poll_next(cx)).await
                    {
                        if let Some(wait) = exchange.complete() {
                            R::spawn_local(wait);
                        }
                    }
                });
                send
            })
            .clone()
    }
}
