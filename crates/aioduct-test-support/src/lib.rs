pub mod mixed_chain;
pub mod observation;
pub mod proxy_incoming_multipart;

/// Generates a fresh password for a loopback authentication test.
pub fn random_password() -> String {
    let mut secret = [0u8; 16];
    aioduct_test_server::tls::crypto_provider_value()
        .secure_random
        .fill(&mut secret)
        .expect("generate a test password");
    format!("{:032x}", u128::from_be_bytes(secret))
}

/// Run each async case with a fresh native client on its own executor.
/// Feature gates expand in the integration test, where client features are selected.
#[macro_export]
macro_rules! native_client_tests {
    ($($case:ident),+ $(,)?) => {
        $(
            mod $case {
                use aioduct::RuntimeCompletion as _;

                #[cfg(feature = "tokio")]
                #[test]
                fn tokio() {
                    aioduct::runtime::TokioRuntime::block_on(async {
                        super::$case(aioduct::TokioClient::new()).await;
                    }).unwrap();
                }

                #[cfg(feature = "smol")]
                #[test]
                fn smol() {
                    aioduct::runtime::SmolRuntime::block_on(async {
                        super::$case(aioduct::SmolClient::new()).await;
                    }).unwrap();
                }

                #[cfg(feature = "compio")]
                #[test]
                fn compio() {
                    aioduct::runtime::CompioRuntime::block_on(async {
                        super::$case(aioduct::CompioClient::new()).await;
                    }).unwrap();
                }
            }
        )+
    };
}
