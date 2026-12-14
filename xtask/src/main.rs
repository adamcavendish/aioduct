mod docs_links;
mod feature_docs;
mod fuzz;
mod test_matrix;

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        print_usage();
        return ExitCode::from(2);
    };

    let result = match command.as_str() {
        "check-test-matrix" => test_matrix::run(args),
        "check-docs-links" => docs_links::run(args),
        "check-feature-docs" => feature_docs::run(args),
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
  check-test-matrix    Verify multi-runtime contract test symmetry and discovery invariants
  check-docs-links     Verify local Markdown links in AGENTS.md, README.md, docs/, and .agents/
  check-feature-docs   Verify public Cargo features match docs/src/feature_flags.md
  fuzz                 Build, replay seeds, or run bounded nightly cargo-fuzz exploration

Run `cargo xtask <COMMAND> --help` for command-specific options."
    );
}
