mod config;
mod stream;
mod verifier;

pub use config::{AlpnProtocol, RustlsConnector};
pub use stream::TlsStream;

#[cfg(all(test, feature = "rustls"))]
use verifier::NoVerifier;

#[cfg(all(test, feature = "rustls"))]
mod tests;
