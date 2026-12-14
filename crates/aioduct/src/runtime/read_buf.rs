use std::io;
use std::task::{Poll, ready};

use hyper::rt::ReadBufCursor;

/// Adapt a reader that requires initialized bytes to Hyper's unfilled cursor.
pub(super) fn poll_initialized(
    mut buf: ReadBufCursor<'_>,
    read: impl FnOnce(&mut [u8]) -> Poll<io::Result<usize>>,
) -> Poll<io::Result<()>> {
    let n = ready!(read(buf.initialize_unfilled()))?;
    if n > buf.remaining() {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reader reported more bytes than the supplied buffer",
        )));
    }
    // SAFETY: initialize_unfilled initialized the entire tail and n fits that tail.
    unsafe { buf.advance(n) };
    Poll::Ready(Ok(()))
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;

    use hyper::rt::ReadBuf;

    use super::*;

    #[test]
    fn read_commits_only_the_reported_prefix() {
        let mut storage = [MaybeUninit::uninit(); 8];
        let mut buf = ReadBuf::uninit(&mut storage);
        buf.unfilled().put_slice(b"a");
        assert!(
            poll_initialized(buf.unfilled(), |tail| {
                assert_eq!(tail, &[0; 7]);
                tail[0] = b'b';
                Poll::Pending
            })
            .is_pending()
        );
        assert_eq!(buf.filled(), b"a");
        let result = poll_initialized(buf.unfilled(), |tail| {
            tail[..2].copy_from_slice(b"bc");
            Poll::Ready(Ok(2))
        });
        assert!(matches!(result, Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"abc");
        let result = poll_initialized(buf.unfilled(), |tail| Poll::Ready(Ok(tail.len() + 1)));
        assert!(matches!(result, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(buf.filled(), b"abc");
    }
}
