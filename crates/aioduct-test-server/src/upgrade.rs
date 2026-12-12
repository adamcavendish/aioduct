use std::pin::Pin;
use std::task::Poll;

pub async fn hyper_read<T>(io: &mut T, bytes: &mut [u8]) -> Result<usize, String>
where
    T: hyper::rt::Read + Unpin,
{
    std::future::poll_fn(|cx| {
        let mut buffer = hyper::rt::ReadBuf::new(bytes);
        match hyper::rt::Read::poll_read(Pin::new(&mut *io), cx, buffer.unfilled()) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buffer.filled().len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
    .map_err(|error| format!("tunnel read failed: {error}"))
}

pub async fn hyper_read_exact<T>(io: &mut T, bytes: &mut [u8]) -> Result<(), String>
where
    T: hyper::rt::Read + Unpin,
{
    let mut filled = 0;
    while filled < bytes.len() {
        let read = hyper_read(io, &mut bytes[filled..]).await?;
        if read == 0 {
            return Err("tunnel closed before the expected bytes arrived".to_owned());
        }
        filled += read;
    }
    Ok(())
}

pub async fn hyper_write_all<T>(io: &mut T, bytes: &[u8]) -> Result<(), String>
where
    T: hyper::rt::Write + Unpin,
{
    let mut written = 0;
    while written < bytes.len() {
        let count = std::future::poll_fn(|cx| {
            hyper::rt::Write::poll_write(Pin::new(&mut *io), cx, &bytes[written..])
        })
        .await
        .map_err(|error| format!("tunnel write failed: {error}"))?;
        if count == 0 {
            return Err("tunnel write returned zero".to_owned());
        }
        written += count;
    }
    std::future::poll_fn(|cx| hyper::rt::Write::poll_flush(Pin::new(&mut *io), cx))
        .await
        .map_err(|error| format!("tunnel flush failed: {error}"))
}
