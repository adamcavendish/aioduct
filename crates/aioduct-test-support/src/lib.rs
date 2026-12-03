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
