#![cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]

use std::path::{Path, PathBuf};
use std::time::Duration;

use aioduct::wasmtime::{ExactOriginPolicy, WasiHttpHost};
use aioduct_test_support::observation::TestObserver;
use http::HeaderValue;
use http::header::AUTHORIZATION;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, OptLevel, Store};
use wasmtime_wasi::p2::bindings::Command as WasiCommand;
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

struct HostState {
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    hooks: WasiHttpHost,
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for HostState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.hooks,
        }
    }
}

struct GuestRunOutput {
    requests: Vec<String>,
    stdout: String,
    stderr: String,
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_wasi_client_is_serviced_and_observed_by_host_adapter()
-> Result<(), Box<dyn std::error::Error>> {
    // Compile the WASI-P2 guest component once and exercise both NoopObserver
    // and TestObserver against separate stores on the same compiled component.
    let component = tokio::task::spawn_blocking(load_wasi_demo_component).await??;

    let (addr, noop_run) = run_guest_with_observer(&component, aioduct::NoopObserver).await?;
    assert_eq!(noop_run.requests.len(), 3);
    for request in &noop_run.requests {
        assert!(request.contains("authorization: Bearer e2e-secret"));
        assert!(request.contains(&format!("host: {addr}\r\n")));
    }
    let post = noop_run
        .requests
        .iter()
        .find(|request| request.starts_with("POST /post "))
        .expect("guest should send POST /post");
    assert!(
        post.contains("\"message\":\"hello from WASI\"")
            && post.contains("\"runtime\":\"wasm32-wasip2\""),
        "server should receive the guest JSON body:\n{post}"
    );
    assert!(
        noop_run.stderr.is_empty(),
        "guest stderr:\n{}",
        noop_run.stderr
    );
    assert!(
        noop_run.stdout.contains("Status: 200"),
        "guest stdout:\n{}",
        noop_run.stdout
    );
    assert!(
        noop_run.stdout.contains("Expected error:"),
        "guest should exercise error_for_status:\n{}",
        noop_run.stdout
    );

    let observer = TestObserver::default();
    let (_addr, observed_run) = run_guest_with_observer(&component, observer.clone()).await?;
    assert_eq!(observed_run.requests.len(), 3);

    let phases = observer.phases();
    assert!(!phases.is_empty(), "observer should capture events");
    assert!(
        phases.iter().any(|e| e.contains("RequestStart")),
        "observer should capture RequestStart event. Events: {phases:?}"
    );
    assert!(
        phases.iter().any(|e| e.contains("ResponseHeaders")),
        "observer should capture ResponseHeaders event. Events: {phases:?}"
    );
    assert!(
        observed_run.stderr.is_empty(),
        "guest stderr should be empty:\n{}",
        observed_run.stderr
    );
    assert!(
        observed_run.stdout.contains("Status: 200"),
        "guest stdout:\n{}",
        observed_run.stdout
    );

    Ok(())
}

async fn run_guest_with_observer<O>(
    component: &Component,
    observer: O,
) -> Result<(std::net::SocketAddr, GuestRunOutput), Box<dyn std::error::Error>>
where
    O: aioduct::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    let (addr, server) = demo_server().await?;
    let origin = format!("http://{addr}");
    let hooks = test_host(
        ExactOriginPolicy::new(&origin)?
            .forbid_sensitive_headers()
            .inject_header(AUTHORIZATION, HeaderValue::from_static("Bearer e2e-secret"))
            .header_limit(16 * 1024)
            .body_limit(1024 * 1024),
        observer,
    )?;

    let stdout = MemoryOutputPipe::new(16 * 1024);
    let stderr = MemoryOutputPipe::new(16 * 1024);
    let mut wasi = WasiCtx::builder();
    wasi.stdout(stdout.clone());
    wasi.stderr(stderr.clone());
    wasi.env("AIODUCT_WASI_DEMO_URL", origin);

    let engine = component.engine();
    let mut store = Store::new(
        engine,
        HostState {
            table: ResourceTable::new(),
            wasi: wasi.build(),
            http: WasiHttpCtx::new(),
            hooks,
        },
    );

    let mut linker = Linker::new(engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
    wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)?;
    let command = WasiCommand::instantiate_async(&mut store, component, &linker).await?;
    command
        .wasi_cli_run()
        .call_run(&mut store)
        .await?
        .map_err(|()| std::io::Error::other("guest returned failure"))?;

    let requests = tokio::time::timeout(Duration::from_secs(5), server).await??;
    Ok((
        addr,
        GuestRunOutput {
            requests,
            stdout: String::from_utf8_lossy(&stdout.contents()).into_owned(),
            stderr: String::from_utf8_lossy(&stderr.contents()).into_owned(),
        },
    ))
}

fn test_host<O>(
    policy: ExactOriginPolicy,
    observer: O,
) -> Result<WasiHttpHost, Box<dyn std::error::Error>>
where
    O: aioduct::Observer + Send + Sync,
    O::Context: Send,
    O::Observation: Send + Sync,
    O::ConnectionObservation: Send + Sync,
{
    let builder = WasiHttpHost::builder().policy(policy);
    #[cfg(feature = "tokio")]
    {
        Ok(builder
            .transport(aioduct::TokioClient::builder().observer(observer).build()?)
            .build()?)
    }
    #[cfg(all(not(feature = "tokio"), feature = "smol"))]
    {
        Ok(builder
            .transport(aioduct::SmolClient::builder().observer(observer).build()?)
            .build()?)
    }
    #[cfg(all(not(feature = "tokio"), not(feature = "smol"), feature = "compio"))]
    {
        Ok(builder
            .transport(
                aioduct::wasmtime::CompioHostTransport::from_builder_factory(move || {
                    aioduct::CompioClient::builder().observer(observer)
                })?,
            )
            .build()?)
    }
}

fn load_wasi_demo_component() -> wasmtime::Result<Component> {
    let path = match std::env::var_os("AIODUCT_WASI_DEMO_WASM") {
        Some(prebuilt) if !prebuilt.is_empty() => PathBuf::from(prebuilt),
        _ => build_wasi_demo_component()?,
    };
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Enable);
    // The demo runs once per test. Skip optimizing guest code for repeated execution.
    config.cranelift_opt_level(OptLevel::None);
    Component::from_file(&Engine::new(&config)?, path)
}

fn build_wasi_demo_component() -> std::io::Result<PathBuf> {
    let root = workspace_root();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = std::process::Command::new(cargo);
    command.env_clear();
    for key in [
        "ALL_PROXY",
        "CARGO_HOME",
        "CARGO_HTTP_MULTIPLEXING",
        "CARGO_INCREMENTAL",
        "CARGO_NET_GIT_FETCH_WITH_CLI",
        "CARGO_TARGET_DIR",
        "CARGO_TERM_COLOR",
        "HOME",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "PATH",
        "RUSTC",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "SSL_CERT_DIR",
        "SSL_CERT_FILE",
        "TEMP",
        "TMP",
        "TMPDIR",
        "USER",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.current_dir(&root).args([
        "build",
        "-p",
        "example-wasi-p2-demo",
        "--target",
        "wasm32-wasip2",
    ]);
    // Keep host rustflags out of the WASI guest build. In coverage runs this
    // prevents `-C instrument-coverage` or host linker flags from leaking into
    // wasm32-wasip2.
    command.env("RUSTFLAGS", "-Dwarnings");
    let output = command.output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "failed to build WASI demo component\nstatus: {}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .map(|path| {
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        })
        .unwrap_or_else(|| root.join("target"));
    Ok(target
        .join("wasm32-wasip2")
        .join("debug")
        .join("example-wasi-p2-demo.wasm"))
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate should live under workspace/crates")
        .to_path_buf()
}

async fn demo_server()
-> std::io::Result<(std::net::SocketAddr, tokio::task::JoinHandle<Vec<String>>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut requests = Vec::new();
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let request = read_http_request(&mut stream).await.unwrap_or_default();
            let response = response_for_request(&request);
            let _ = stream.write_all(response.as_bytes()).await;
            requests.push(request);
        }
        requests
    });
    Ok((addr, handle))
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..read]);
        if request_complete(&bytes) || bytes.len() > 16 * 1024 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn request_complete(bytes: &[u8]) -> bool {
    let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let headers = String::from_utf8_lossy(&bytes[..header_end]);
    let content_length = headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    bytes.len() >= header_end + 4 + content_length
}

fn response_for_request(request: &str) -> String {
    let first_line = request.lines().next().unwrap_or_default();
    let (status, content_type, body) = if first_line.starts_with("GET /get ") {
        ("200 OK", "text/plain", "hello from host adapter\n")
    } else if first_line.starts_with("POST /post ") {
        ("200 OK", "application/json", "{\"ok\":true}\n")
    } else if first_line.starts_with("GET /status/404 ") {
        ("404 Not Found", "text/plain", "")
    } else {
        (
            "500 Internal Server Error",
            "text/plain",
            "unexpected path\n",
        )
    };
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}
