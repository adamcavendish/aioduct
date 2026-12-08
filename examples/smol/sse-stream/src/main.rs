use aioduct_example_support::smol_threads;

use aioduct::SmolClient;
fn main() -> Result<(), aioduct::AioductError> {
    // SAFETY: main has not started any other threads.
    unsafe { smol_threads::configure() };
    smol::block_on(async {
        let client = SmolClient::builder().build().unwrap();

        // Connect to an SSE endpoint
        println!("Connecting to SSE stream...");
        let resp = client
            .get("https://httpbin.org/sse")?
            .header(
                http::header::ACCEPT,
                http::HeaderValue::from_static("text/event-stream"),
            )
            .send()
            .await?;

        println!("Status: {}", resp.status());

        // Convert to SSE stream and consume events
        let mut stream = resp.into_sse_stream();

        let mut count = 0;
        while let Some(event) = stream.next().await {
            match event {
                Ok(sse) => {
                    match sse {
                        aioduct::SseEvent::Message(m) => {
                            println!(
                                "Event: type={:?}, data={:?}, id={:?}",
                                m.event, m.data, m.last_event_id
                            );
                            count += 1;
                        }
                        aioduct::SseEvent::Retry(ms) => {
                            println!("Retry: {ms}ms");
                        }
                    }
                    if count >= 5 {
                        println!("Received {count} events, stopping.");
                        break;
                    }
                }
                Err(e) => {
                    println!("SSE error: {e}");
                    break;
                }
            }
        }

        Ok(())
    })
}
