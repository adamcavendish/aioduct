mod ci_symmetry;
mod dep_boundaries;
mod docs_links;
mod feature_docs;
mod fuzz;
mod sans_io_boundaries;
mod test_matrix;

use std::env;
use std::process::{Command, ExitCode};

/// Builds a `cargo` command with Cargo's parent `cargo run` package metadata
/// variables stripped.
///
/// Running `cargo xtask ...` injects `CARGO_MANIFEST_*`, `CARGO_PKG_*`, and
/// binary metadata variables for `xtask` into the child process. Nested `cargo`
/// invocations inherit those variables, which breaks build-script fingerprints
/// (such as `ring`'s `rerun-if-env-changed=CARGO_PKG_NAME`) and forces later
/// top-level `cargo` commands to recompile the dependency graph.
pub(crate) fn clean_cargo_command() -> Command {
    let mut cmd = Command::new("cargo");
    scrub_cargo_run_env(&mut cmd, env::vars_os().map(|(key, _)| key));
    cmd
}

fn scrub_cargo_run_env<I, S>(cmd: &mut Command, env_keys: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    for key in env_keys {
        let key_os = key.as_ref();
        if let Some(name) = key_os.to_str()
            && is_cargo_run_package_var(name)
        {
            cmd.env_remove(key_os);
        }
    }
}

fn is_cargo_run_package_var(name: &str) -> bool {
    matches!(
        name,
        "CARGO_MANIFEST_DIR"
            | "CARGO_MANIFEST_PATH"
            | "CARGO_MANIFEST_LINKS"
            | "CARGO_BIN_NAME"
            | "CARGO_CRATE_NAME"
            | "CARGO_PRIMARY_PACKAGE"
            | "CARGO_TARGET_TMPDIR"
            | "OUT_DIR"
    ) || name.starts_with("CARGO_PKG_")
        || name.starts_with("CARGO_BIN_EXE_")
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        print_usage();
        return ExitCode::from(2);
    };

    let result = match command.as_str() {
        "check-ci-symmetry" => ci_symmetry::run(args),
        "check-dep-boundaries" => dep_boundaries::run(args),
        "check-test-matrix" => test_matrix::run(args),
        "check-docs-links" => docs_links::run(args),
        "check-feature-docs" => feature_docs::run(args),
        "check-sans-io-boundaries" => sans_io_boundaries::run(args),
        "fuzz" => fuzz::run(args),
        "-h" | "--help" | "help" => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!("error: unknown xtask subcommand `{other}`");
            print_usage();
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!(
        "\
Usage: cargo xtask <COMMAND> [OPTIONS]

Commands:
  check-ci-symmetry         Verify CI and Justfile runtime symmetry across tokio, smol, and compio
  check-dep-boundaries      Verify Compio backend manifest features and ratcheted hyper dependency allowlist
  check-test-matrix         Verify multi-runtime contract test symmetry and discovery invariants
  check-docs-links          Verify local Markdown links in user, contributor, and agent documentation
  check-feature-docs        Verify public Cargo features match docs/src/feature_flags.md
  check-sans-io-boundaries  Verify pure Sans-IO and runtime-isolated driver boundaries plus root `#![forbid(unsafe_code)]`
  fuzz                      Build, replay seeds, or run bounded nightly cargo-fuzz exploration

Run `cargo xtask <COMMAND> --help` for command-specific options."
    );
}

#[cfg(test)]
mod tests {
    use super::is_cargo_run_package_var;

    #[test]
    fn cargo_run_env_scrub_targets_package_vars_only() {
        for var in [
            "CARGO_MANIFEST_DIR",
            "CARGO_MANIFEST_PATH",
            "CARGO_MANIFEST_LINKS",
            "CARGO_PKG_NAME",
            "CARGO_PKG_VERSION",
            "CARGO_PKG_VERSION_MAJOR",
            "CARGO_PKG_VERSION_PRE",
            "CARGO_BIN_NAME",
            "CARGO_BIN_EXE_xtask",
            "CARGO_CRATE_NAME",
            "CARGO_PRIMARY_PACKAGE",
            "CARGO_TARGET_TMPDIR",
            "OUT_DIR",
        ] {
            assert!(
                is_cargo_run_package_var(var),
                "expected `{var}` to be scrubbed"
            );
        }

        for keep in [
            "CARGO",
            "CARGO_HOME",
            "CARGO_TARGET_DIR",
            "CARGO_INCREMENTAL",
            "CARGO_TERM_COLOR",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "RUSTFLAGS",
            "PATH",
        ] {
            assert!(
                !is_cargo_run_package_var(keep),
                "expected `{keep}` to be preserved"
            );
        }
    }
}
