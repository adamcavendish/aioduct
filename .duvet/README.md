# RFC Traceability (Duvet)

`aioduct` uses [Duvet](https://github.com/awslabs/duvet) (`0.4.2`) to link curated RFC
requirements in vendored canonical texts under `references/rfc/` directly to
implementation sites and test assertions.

Duvet is installed as a standalone CLI tool and is **not** a crate dependency.

## Installation

Install the pinned version:

```sh
cargo install --locked duvet --version 0.4.2
```

## Local Workflow

All commands run offline against the vendored RFC text in `references/rfc/`:

- Refresh the snapshot and build the HTML report:

  ```sh
  just duvet-report
  ```

- Run the read-only check used by CI (fails on snapshot drift or broken quotes/sections
  without modifying `.duvet/snapshot.txt`):

  ```sh
  just duvet-check
  ```

- View the interactive report locally by opening `.duvet/reports/report.html` in a browser.
  Generated reports and caches under `.duvet/reports/` and `.duvet/specifications/` are
  gitignored and must not be committed.

## Adding or Updating Tracked Clauses

1. **Vendor the RFC first.** References must target local canonical RFC text under
   `references/rfc/rfcXXXX.txt` using a consistent relative path and `#section-X.Y` anchor.
2. **Add an explicit `[[spec]]` entry** in `.duvet/requirements/<topic>.toml` quoting the
   exact normative text. Set `level = "MUST"` / `"SHOULD"` / `"MAY"` when the RFC 2119
   keyword sits in an enclosing sentence (such as an introductory list lead-in). Avoid
   unreviewed bulk extraction of an entire RFC, which conflates server obligations with
   client requirements.
3. **Annotate implementations and tests** with `//=` metadata and `//#` quote lines:
   - `crates/aioduct/src/**/*.rs` defaults to `type=implementation`. Unit tests living
     under `src/` **must** explicitly specify `//= type=test`.
   - `crates/aioduct/tests/**/*.rs` defaults to `type=test`.
   - Use `//= type=implication` only with an independent justification in `//= reason=...`.
   - Record confirmed compliance gaps as `todo` (in `.duvet/todos/*.toml` and/or inline
     `//= type=todo`) rather than masking them with `exception`.
   - Use `exception` only for genuinely inapplicable requirements, stating the role or
     platform rationale.
4. **Refresh and review `.duvet/snapshot.txt`** with `just duvet-report`, then verify
   `just duvet-check` passes cleanly.

## Review Rules and Limitations

- **CI is strictly read-only.** The `duvet` CI job runs `duvet report --ci` and uploads
  `.duvet/reports/report.html` as a workflow artifact. CI never refreshes or commits
  snapshots.
- **Snapshots track annotation categories per clause, not runtime execution.** Removing the
  sole `implementation` or `test` annotation for a clause changes `.duvet/snapshot.txt`
  and fails CI. However, if multiple tests cite the same clause, deleting or disabling one
  runtime's test does not change the snapshot — runtime execution and test discovery are
  enforced separately in the nextest CI matrix.
- **Unverified edge cases stay explicit.** For example, RFC 9110 §10.2.2 fragment
  inheritance currently verifies absent vs. non-empty `Location` fragments; explicit empty
  fragments (`#`) remain tracked separately rather than implied covered.
- **Tool upgrades are reviewed separately.** Upgrading the pinned `duvet` version must be
  done in its own change with extraction and snapshot diffs reviewed explicitly.
