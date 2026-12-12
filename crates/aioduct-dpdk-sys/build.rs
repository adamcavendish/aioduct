use std::env;
use std::error::Error;
use std::ffi::OsStr;
use std::process::{Command, exit};

use cc::Build;
use pkg_config::Config;

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    exit(1);
}

fn main() {
    println!("cargo::rerun-if-changed=csrc/dpdk_shim.c");

    if env::var_os("CARGO_FEATURE_DPDK").is_none() {
        return;
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        fail("aioduct-dpdk-sys `dpdk` feature is only supported on Linux");
    }

    let lib = Config::new()
        .atleast_version("24.11.2")
        .probe("libdpdk")
        .unwrap_or_else(|err| {
            fail(&format!(
                "DPDK 24.11.2 or later is required. Check PKG_CONFIG_PATH for libdpdk.pc: {err}"
            ))
        });
    let flags = dpdk_cflags()
        .unwrap_or_else(|err| fail(&format!("failed to read libdpdk compiler flags: {err}")));

    Build::new()
        .file("csrc/dpdk_shim.c")
        .std("gnu11")
        .opt_level(2)
        .warnings(true)
        .extra_warnings(true)
        .flag("-Wno-unused-parameter")
        .includes(lib.include_paths)
        .flags(flags)
        .compile("aioduct_dpdk_shim");
}

// pkg_config::Library omits DPDK's forced include (-include rte_config.h)
// and the ISA flags required by its inline functions.
fn dpdk_cflags() -> Result<Vec<String>, Box<dyn Error>> {
    // Match the probe's target-specific wrapper and search paths.
    let target = env::var("TARGET")?;
    let kind = if env::var("HOST")? == target {
        "HOST"
    } else {
        "TARGET"
    };
    let target_env = |name: &str| {
        env::var_os(format!("{name}_{target}"))
            .or_else(|| env::var_os(format!("{name}_{}", target.replace('-', "_"))))
            .or_else(|| env::var_os(format!("{kind}_{name}")))
            .or_else(|| env::var_os(name))
    };
    let query = |program: &OsStr| {
        let mut cmd = Command::new(program);
        for name in [
            "PKG_CONFIG_PATH",
            "PKG_CONFIG_LIBDIR",
            "PKG_CONFIG_SYSROOT_DIR",
        ] {
            if let Some(value) = target_env(name) {
                cmd.env(name, value);
            }
        }
        cmd.args(["--cflags-only-other", "libdpdk"]).output()
    };
    let output = match target_env("PKG_CONFIG") {
        Some(program) => query(&program),
        None => query(OsStr::new("pkg-config")).or_else(|_| query(OsStr::new("pkgconf"))),
    }?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned().into());
    }
    shlex::split(str::from_utf8(&output.stdout)?).ok_or_else(|| "invalid quoting in Cflags".into())
}
