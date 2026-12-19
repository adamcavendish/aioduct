mod boundary_and_io;
mod classifiers;
mod context_and_display;

use http::Uri;

use super::AioductError;

pub(super) fn with_url(error: AioductError, url: Uri) -> AioductError {
    error.with_url(url)
}
