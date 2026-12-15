use std::future::{Future, Ready, ready};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use super::lookup_all;
use crate::{AioductError, ResolveRequest, RuntimeCompletion};

#[test]
fn empty_system_address_list_is_an_error() {
    let empty: &[SocketAddr] = &[];
    let error = lookup_all(empty).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    assert!(AioductError::Io(error).is_dns());
}

#[test]
fn custom_runtime_inherits_system_dns_without_a_tokio_context() {
    struct CustomRuntime;

    impl RuntimeCompletion for CustomRuntime {
        type Mode = crate::mode::SendMode;
        type Sleep = Ready<()>;

        fn sleep(_: Duration) -> Self::Sleep {
            ready(())
        }

        fn block_on<F: Future>(future: F) -> Result<F::Output, AioductError> {
            Ok(smol::block_on(future))
        }
    }

    let resolver = CustomRuntime::default_resolver().unwrap();
    let addresses = CustomRuntime::block_on(
        resolver
            .resolve(ResolveRequest::new("localhost", 8080))
            .drive::<CustomRuntime>(),
    )
    .unwrap()
    .unwrap();
    assert!(!addresses.is_empty());
    assert!(addresses[0].ip().is_loopback());
    assert_eq!(addresses[0].port(), 8080);
}
