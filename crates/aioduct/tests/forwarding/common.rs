use std::future::Future;
use std::thread::JoinHandle;

use http::header::{HOST, HeaderValue};
use http::uri::Authority;
use http::{Request, Version};

pub(crate) fn valid_forward_request<B>(mut request: Request<B>) -> Request<B> {
    if request.version() == Version::HTTP_11 && !request.headers().contains_key(HOST) {
        let host = request
            .uri()
            .authority()
            .map(Authority::as_str)
            .unwrap_or("downstream.test")
            .to_owned();
        request
            .headers_mut()
            .insert(HOST, HeaderValue::from_str(&host).unwrap());
    }
    request
}

pub(crate) struct LoopbackThread {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackThread {
    pub(crate) fn spawn<T: Send + 'static>(
        server: impl Future<Output = T> + Send + 'static,
    ) -> (Self, T) {
        let (ready, started) = std::sync::mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    ready.send(server.await).unwrap();
                    let _ = stopped.await;
                });
        });
        let info = started.recv().unwrap();
        (
            Self {
                stop: Some(stop),
                thread: Some(thread),
            },
            info,
        )
    }
}

impl Drop for LoopbackThread {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
