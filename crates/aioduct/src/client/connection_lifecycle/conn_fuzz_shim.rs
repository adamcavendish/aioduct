//! Thin internal fuzz facade for constructing mock H1/H2 connections.
//!
//! Pairs [`FuzzMockIo`] and [`FuzzMockDriver`] with Hyper HTTP/1.1 and
//! internal `h2_transport` handshakes without exposing crate-private types.

use std::future::Future;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http::header::{HOST, TRANSFER_ENCODING};
use http::{Method, Request, Uri};
use http_body::{Body, Frame};

use super::mock_io_fuzz_shim::{FuzzMockDriver, FuzzMockIo, FuzzSendConn, FuzzUploadControl};
use crate::body::{BoxBodyLocal, BoxBodySend};
use crate::core::time::MonoTime;
use crate::error::AioductError;
use crate::h2_proto::settings::LocalSettings;
use crate::h2_transport::{FnNowH2Clock, handshake_with_clock_instance};
use crate::mode::{LocalMode, SendMode};
use crate::pool::{H2Body, HttpConnection, PooledConnection};
use crate::response::{Response, ResponseBody};
use crate::runtime::task_group::TaskGroup;

/// Opaque wrapper around `TaskGroup`.
#[derive(Clone)]
pub struct FuzzTaskGroupHandle(pub(super) TaskGroup);

impl FuzzTaskGroupHandle {
    /// Request graceful closure of all tracked tasks.
    pub fn close(&self) {
        self.0.close();
    }

    /// Return whether closure has been requested.
    pub fn is_closing(&self) -> bool {
        self.0.is_closing()
    }
}

/// Opaque wrapper around a `LocalMode` `PooledConnection`.
pub struct FuzzLocalConn(pub(super) PooledConnection<BoxBodyLocal>);

impl FuzzLocalConn {
    /// Mark `h1_request_close` on the connection.
    pub fn set_h1_request_close(&mut self, value: bool) {
        self.0.h1_request_close = value;
    }
}

/// Opaque wrapper around a real Hyper `Incoming` wire response.
pub struct FuzzWireResponse(pub(super) Response<ResponseBody<SendMode>>);

struct GatedUploadBody(FuzzUploadControl);

impl Body for GatedUploadBody {
    type Data = Bytes;
    type Error = AioductError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        self.0.poll_finished(cx)
    }
}

/// Tuple returned by mock H1 connection constructors.
pub type FuzzH1Pair<C> = (C, FuzzMockDriver, Option<FuzzTaskGroupHandle>, FuzzMockIo);

fn make_h1_pair<B>(
    created_at: MonoTime,
    with_task_group: bool,
    initial_read: &[u8],
) -> Option<(
    PooledConnection<B>,
    FuzzMockDriver,
    Option<FuzzTaskGroupHandle>,
    FuzzMockIo,
)>
where
    B: Body<Data = Bytes, Error = AioductError> + Unpin + 'static,
{
    let io = FuzzMockIo::new(initial_read);
    let mut hs = pin!(hyper::client::conn::http1::handshake::<_, B>(io.clone()));
    let Poll::Ready(Ok((sender, conn))) = hs.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    else {
        return None;
    };
    let group = with_task_group.then(TaskGroup::default);
    let fut: Pin<Box<dyn Future<Output = ()>>> = match &group {
        Some(g) => Box::pin(g.track(async move {
            let _ = conn.await;
        })?),
        None => Box::pin(async move {
            let _ = conn.await;
        }),
    };
    let mut driver = FuzzMockDriver::new(io.clone(), fut);
    driver.poll_step();
    let mut pooled = PooledConnection::new_h1_with_observation(sender, None, created_at);
    pooled.task_group = group.clone();
    Some((pooled, driver, group.map(FuzzTaskGroupHandle), io))
}

/// Create a mock `SendMode` HTTP/1.1 connection pair.
pub fn make_h1_send(
    created_at: MonoTime,
    with_task_group: bool,
    initial_read: &[u8],
) -> Option<FuzzH1Pair<FuzzSendConn>> {
    let (pooled, driver, group, io) =
        make_h1_pair::<BoxBodySend>(created_at, with_task_group, initial_read)?;
    Some((FuzzSendConn(pooled), driver, group, io))
}

/// Create a mock `LocalMode` HTTP/1.1 connection pair.
pub fn make_h1_local(
    created_at: MonoTime,
    with_task_group: bool,
    initial_read: &[u8],
) -> Option<FuzzH1Pair<FuzzLocalConn>> {
    let (pooled, driver, group, io) =
        make_h1_pair::<BoxBodyLocal>(created_at, with_task_group, initial_read)?;
    Some((FuzzLocalConn(pooled), driver, group, io))
}

/// Create a mock `SendMode` HTTP/2 connection with synchronous preface ACK.
pub fn make_h2_send(
    now_fn: fn() -> MonoTime,
    created_at: MonoTime,
    with_task_group: bool,
) -> Option<(FuzzSendConn, FuzzMockDriver, Option<FuzzTaskGroupHandle>)> {
    const H2_INIT: [u8; 18] = [
        0, 0, 0, 4, 0, 0, 0, 0, 0, // SETTINGS
        0, 0, 0, 4, 1, 0, 0, 0, 0, // SETTINGS ACK
    ];
    let io = FuzzMockIo::new(&H2_INIT);
    let (sender, conn) = handshake_with_clock_instance::<_, _, H2Body<BoxBodySend>>(
        FnNowH2Clock::new(now_fn),
        io.clone(),
        LocalSettings::default(),
    );
    let group = with_task_group.then(TaskGroup::default);
    let fut: Pin<Box<dyn Future<Output = ()>>> = match &group {
        Some(g) => Box::pin(g.track(conn)?),
        None => Box::pin(conn),
    };
    let mut driver = FuzzMockDriver::new(io, fut);
    driver.poll_step();
    driver.poll_step();
    let mut pooled = PooledConnection::new_h2_with_observation(sender, None, created_at);
    pooled.task_group = group.clone();
    Some((FuzzSendConn(pooled), driver, group.map(FuzzTaskGroupHandle)))
}

fn gate_h1_inner<B>(
    conn: &mut PooledConnection<B>,
    driver: &mut FuzzMockDriver,
    io: &FuzzMockIo,
    response_head: &[u8],
    wrap_body: fn(GatedUploadBody) -> B,
) -> Option<(
    http::Response<hyper::body::Incoming>,
    FuzzUploadControl,
    Uri,
)>
where
    B: Body<Data = Bytes, Error = AioductError> + Unpin + 'static,
{
    let upload = FuzzUploadControl::new();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(HOST, "example.com")
        .header(TRANSFER_ENCODING, "chunked")
        .body(wrap_body(GatedUploadBody(upload.clone())))
        .ok()?;
    let HttpConnection::H1(sender) = &mut conn.conn else {
        return None;
    };
    let mut send_fut = pin!(sender.send_request(req));
    let mut cx = Context::from_waker(Waker::noop());
    let _ = send_fut.as_mut().poll(&mut cx);
    driver.poll_step();
    io.push_read(response_head);
    for _ in 0..8 {
        driver.poll_step();
        if let Poll::Ready(Ok(resp)) = send_fut.as_mut().poll(&mut cx) {
            let uri = "http://example.com/upload".parse::<Uri>().ok()?;
            return Some((resp, upload, uri));
        }
    }
    None
}

/// Send a gated chunked POST over a mock `SendMode` H1 connection.
pub fn gate_h1_send(
    conn: &mut FuzzSendConn,
    driver: &mut FuzzMockDriver,
    io: &FuzzMockIo,
    response_head: &[u8],
) -> Option<(FuzzWireResponse, FuzzUploadControl)> {
    let (resp, upload, uri) = gate_h1_inner(&mut conn.0, driver, io, response_head, |b| {
        crate::body::box_send_body(b)
    })?;
    Some((
        FuzzWireResponse(Response::new(resp.map(ResponseBody::from_incoming), uri)),
        upload,
    ))
}

/// Send a gated chunked POST over a mock `LocalMode` H1 connection.
pub fn gate_h1_local(
    conn: &mut FuzzLocalConn,
    driver: &mut FuzzMockDriver,
    io: &FuzzMockIo,
    response_head: &[u8],
) -> Option<(Response<ResponseBody<LocalMode>>, FuzzUploadControl)> {
    let (resp, upload, uri) =
        gate_h1_inner(&mut conn.0, driver, io, response_head, |b| Box::pin(b))?;
    Some((
        Response::new(resp.map(ResponseBody::from_incoming), uri),
        upload,
    ))
}
