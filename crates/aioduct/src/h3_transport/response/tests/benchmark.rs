//! Isolate ownership overhead; this is not an end-to-end H3 throughput benchmark.

use std::hint::black_box;
use std::time::Instant;

use super::*;

struct Frames(usize);

impl Body for Frames {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> FrameResult {
        if self.0 == 0 {
            return Poll::Ready(None);
        }
        self.0 -= 1;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"payload")))))
    }
}

fn measure(managed: bool, frames: usize, requests: usize) -> f64 {
    let owners = ResponseOwners::default();
    let waker = Waker::from(Arc::new(WakeCount::default()));
    let mut cx = Context::from_waker(&waker);
    let start = Instant::now();
    for _ in 0..requests {
        let mut body: crate::body::BoxBodySend = if managed {
            crate::body::box_send_body(owners.register(Frames(black_box(frames))))
        } else {
            crate::body::box_send_body(Frames(black_box(frames)))
        };
        for _ in 0..frames {
            assert!(matches!(
                black_box(Pin::new(&mut body).poll_frame(&mut cx)),
                Poll::Ready(Some(Ok(_)))
            ));
        }
        assert!(matches!(
            Pin::new(&mut body).poll_frame(&mut cx),
            Poll::Ready(None)
        ));
    }
    let elapsed = start.elapsed().as_nanos() as f64 / requests as f64;
    assert_eq!(owners.active(), 0);
    elapsed
}

#[test]
#[ignore = "manual release-mode comparison of body ownership cost"]
fn response_owner_cost() {
    for frames in [1, 16, 256] {
        let requests = 1_000_000 / frames;
        let mut plain = Vec::new();
        let mut managed = Vec::new();
        for pair in 0..7 {
            if pair % 2 == 0 {
                plain.push(measure(false, frames, requests));
                managed.push(measure(true, frames, requests));
            } else {
                managed.push(measure(true, frames, requests));
                plain.push(measure(false, frames, requests));
            }
        }
        plain.sort_by(f64::total_cmp);
        managed.sort_by(f64::total_cmp);
        eprintln!(
            "frames={frames} median ns/response: plain={:.1} managed={:.1}; added ns/frame={:.1}",
            plain[3],
            managed[3],
            (managed[3] - plain[3]) / frames as f64
        );
    }
}
