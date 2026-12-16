# Contributing to aioduct

Read the [Rust coding standards](contributing/rust-coding-standards.md) before
writing or reviewing Rust code. The [local development guide](README.md#local-development)
explains how to build the workspace and run tests for specific runtimes.

## Before opening a pull request

- Add a focused test for the behavior you change. For behavior shared across
  runtimes, exercise the same scenario on Tokio, smol, and compio.
- If users can observe the change, update the relevant chapter in the
  [aioduct book](docs/src/SUMMARY.md) in the same pull request.
- Run the affected tests, `just fmt-check`, and `just check-gates`. See the
  [Justfile](Justfile) for additional checks.
