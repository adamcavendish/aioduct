#![cfg(feature = "smol")]

#[test]
fn explicit_h3_without_a_smol_endpoint_returns_unsupported_before_dialing() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    smol::block_on(async {
        let client = aioduct::SmolClient::new();
        let error = client
            .get(&format!("https://{}/", listener.local_addr().unwrap()))
            .unwrap()
            .version(http::Version::HTTP_3)
            .send()
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.inner().unwrap_or(&error),
                aioduct::AioductError::Unsupported(_)
            ),
            "{error:?}"
        );
    });
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
