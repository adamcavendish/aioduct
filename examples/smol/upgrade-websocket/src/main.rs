use aioduct_example_support::smol_threads;

use aioduct::SmolClient;
fn main() -> Result<(), aioduct::AioductError> {
    // SAFETY: main has not started any other threads.
    unsafe { smol_threads::configure() };
    smol::block_on(async {
        let client = SmolClient::builder().build().unwrap();

        // Build an upgrade request (e.g., for WebSocket)
        let resp = client
            .get("wss://echo.websocket.org")?
            .upgrade()
            .header(
                http::header::HeaderName::from_static("sec-websocket-key"),
                http::HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
            )
            .header(
                http::header::HeaderName::from_static("sec-websocket-version"),
                http::HeaderValue::from_static("13"),
            )
            .send()
            .await?;

        println!("Status: {}", resp.status());

        if resp.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            println!("Upgrade successful!");

            // Get the upgraded bidirectional IO stream
            let upgraded = resp.upgrade().await?;

            // `upgraded` implements aioduct::io::PollRead + aioduct::io::PollWrite
            // and with the `tokio` feature, also tokio::io::AsyncRead + AsyncWrite.
            // You can pass it to a WebSocket library like tokio-tungstenite.

            println!("Got upgraded connection: {:?}", upgraded);
            println!("Use with tokio-tungstenite or another WebSocket library");
        } else {
            println!("Server did not upgrade: {}", resp.status());
            println!("Body: {}", resp.text().await?);
        }

        Ok(())
    })
}
