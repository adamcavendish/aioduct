use aioduct_example_support::{smol_threads, wasmtime_host};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // SAFETY: main has not started any other threads.
    unsafe { smol_threads::configure() };
    let observer = wasmtime_host::host_observer("wasmtime-host-smol");
    smol::block_on(async {
        wasmtime_host::run_with_host("smol", &observer, |origin| {
            Ok(aioduct::wasmtime::WasiHttpHost::builder()
                .transport(aioduct::SmolClient::builder().observer(observer).build()?)
                .policy(wasmtime_host::policy_for_origin(origin)?)
                .build()?)
        })
        .await?;
        observer.complete();
        Ok(())
    })
}
