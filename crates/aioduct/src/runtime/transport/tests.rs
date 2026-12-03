use super::*;
use std::future::Future;
use std::task::{Context, Poll, Waker};

#[test]
fn retained_wait_cannot_hold_a_ready_socket_after_revocation() {
    let (ticket, receipt) = DialTicket::new();
    let control = ticket.control().clone();
    let (task, wait) = supervise(ticket, |lifetime| async move {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        super::super::tcp_transport::TcpTransport::connected(Ok(listener), lifetime)
    });
    let mut task = std::pin::pin!(task);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(task.as_mut().poll(&mut cx).is_pending());
    let mut receipt = std::pin::pin!(receipt.disposed());
    assert!(receipt.as_mut().poll(&mut cx).is_pending());
    control.close();
    assert!(task.as_mut().poll(&mut cx).is_ready());
    assert!(matches!(
        receipt.as_mut().poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(
        matches!(std::pin::pin!(wait).poll(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted)
    );
}

#[test]
fn close_is_sticky_across_cancelled_and_repeated_waits() {
    let (ticket, receipt) = DialTicket::new();
    let control = ticket.control().clone();
    let (mut lifetime, returned) = ticket.start().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        std::pin::pin!(lifetime.close_requested())
            .poll(&mut cx)
            .is_pending()
    );
    control.close();
    for _ in 0..2 {
        assert!(
            std::pin::pin!(lifetime.close_requested())
                .poll(&mut cx)
                .is_ready()
        );
    }
    lifetime.finish(Ok(()));
    let mut receipt = std::pin::pin!(receipt.disposed());
    assert!(
        receipt.as_mut().poll(&mut cx).is_pending(),
        "connector is still running"
    );
    returned.send(()).unwrap();
    assert!(matches!(
        receipt.as_mut().poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
}
