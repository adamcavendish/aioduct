#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};

const AIODUCT_SRC_REL: &str = "crates/aioduct/src";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BoundaryMode {
    /// Pure Sans-IO module: no `unsafe`, ambient clocks, ambient entropy, async
    /// runtimes, OS/FFI crates, or OS I/O.
    PureSansIo { allow_std_time_types: bool },
    /// Runtime-isolated async driver: `#![forbid(unsafe_code)]`, no `unsafe`,
    /// no `#[path]` / `include!`, and no direct async runtime/reactor/blocking
    /// crate references (`tokio*`, `smol`, `compio*`, `async_io`, `async_net`,
    /// `blocking`); all runtime hooks must route through `crate::runtime`.
    RuntimeIsolatedDriver,
}

#[derive(Clone, Copy, Debug)]
struct BoundaryTarget {
    /// Path relative to `crates/aioduct/src/`, either a `.rs` file or a
    /// directory module rooted at `mod.rs`.
    rel_path: &'static str,
    mode: BoundaryMode,
}

impl BoundaryTarget {
    const fn strict(rel_path: &'static str) -> Self {
        Self {
            rel_path,
            mode: BoundaryMode::PureSansIo {
                allow_std_time_types: false,
            },
        }
    }

    const fn allowing_std_time_types(rel_path: &'static str) -> Self {
        Self {
            rel_path,
            mode: BoundaryMode::PureSansIo {
                allow_std_time_types: true,
            },
        }
    }

    const fn runtime_isolated(rel_path: &'static str) -> Self {
        Self {
            rel_path,
            mode: BoundaryMode::RuntimeIsolatedDriver,
        }
    }

    const fn allow_std_time_types(self) -> bool {
        matches!(
            self.mode,
            BoundaryMode::PureSansIo {
                allow_std_time_types: true
            }
        )
    }

    const fn is_runtime_isolated_driver(self) -> bool {
        matches!(self.mode, BoundaryMode::RuntimeIsolatedDriver)
    }

    const fn module_kind_label(self) -> &'static str {
        match self.mode {
            BoundaryMode::PureSansIo { .. } => "pure Sans-IO module",
            BoundaryMode::RuntimeIsolatedDriver => "runtime-isolated driver module",
        }
    }

    const fn registry_kind_label(self) -> &'static str {
        match self.mode {
            BoundaryMode::PureSansIo { .. } => "Sans-IO",
            BoundaryMode::RuntimeIsolatedDriver => "runtime-isolated driver",
        }
    }

    fn forbidden_crate_reason(self, name: &str) -> Option<String> {
        match self.mode {
            BoundaryMode::PureSansIo { .. } => forbidden_crate_reason(name),
            BoundaryMode::RuntimeIsolatedDriver => forbidden_runtime_crate_reason(name),
        }
    }
}

/// Pure Sans-IO modules whose production code must remain free of `unsafe`,
/// ambient clocks, ambient entropy, async runtimes, and OS I/O.
const PURE_SANS_IO_TARGETS: &[BoundaryTarget] = &[
    // Core deterministic time, PRNG, and byte-stream I/O primitives
    BoundaryTarget::allowing_std_time_types("core/time.rs"),
    BoundaryTarget::strict("core/entropy.rs"),
    BoundaryTarget::strict("io.rs"),
    // DNS pure Sans-IO state machines, wire codecs, cache, DNSSEC, and config parsers
    BoundaryTarget::strict("dns/addr_select.rs"),
    BoundaryTarget::strict("dns/cache"),
    BoundaryTarget::strict("dns/config.rs"),
    BoundaryTarget::strict("dns/dnssec"),
    BoundaryTarget::strict("dns/hosts.rs"),
    BoundaryTarget::strict("dns/machine"),
    BoundaryTarget::strict("dns/mdns.rs"),
    BoundaryTarget::strict("dns/proto"),
    BoundaryTarget::strict("dns/servers.rs"),
    BoundaryTarget::strict("dns/system_conf/macos_resolver.rs"),
    BoundaryTarget::strict("dns/system_conf/nsswitch.rs"),
    BoundaryTarget::strict("dns/system_conf/resolv_conf.rs"),
    BoundaryTarget::strict("dns/system_conf/windows_parse.rs"),
    BoundaryTarget::strict("dns/wire"),
    // HTTP/2, HTTP/3, QUIC state, Happy Eyeballs, and SSE pure Sans-IO engines
    BoundaryTarget::strict("h2_proto"),
    BoundaryTarget::strict("h3_proto"),
    BoundaryTarget::strict("happy_eyeballs/machine.rs"),
    BoundaryTarget::strict("quic/driver_state.rs"),
    BoundaryTarget::strict("sse"),
    // Endpoint discovery and RFC 9460 service-binding planning
    BoundaryTarget::strict("client/discovery/machine.rs"),
    BoundaryTarget::strict("client/proxy_connect/policy.rs"),
    BoundaryTarget::strict("client/service_binding.rs"),
    BoundaryTarget::strict("endpoint_discovery/evidence.rs"),
    BoundaryTarget::strict("endpoint_discovery/membership.rs"),
    BoundaryTarget::strict("endpoint_discovery/membership/refresh.rs"),
    BoundaryTarget::strict("endpoint_discovery/membership/schedule.rs"),
    BoundaryTarget::strict("endpoint_discovery/service_binding.rs"),
    BoundaryTarget::strict("endpoint_discovery/types.rs"),
    BoundaryTarget::strict("pool/scheduler/membership/isolation/machine.rs"),
    BoundaryTarget::strict("pool/scheduler/membership/machine.rs"),
    BoundaryTarget::strict("pool/scheduler/membership/observation.rs"),
    // Forwarding, proxy planning, and Wasmtime pure policy cores
    BoundaryTarget::strict("forward/dispatch_plan.rs"),
    BoundaryTarget::strict("forward/hop_by_hop.rs"),
    BoundaryTarget::strict("forward/request_target.rs"),
    BoundaryTarget::strict("forward/scheme.rs"),
    BoundaryTarget::strict("forward/trailer_policy.rs"),
    BoundaryTarget::strict("proxy/chain.rs"),
    BoundaryTarget::strict("proxy/config.rs"),
    BoundaryTarget::strict("proxy/connect_proto.rs"),
    BoundaryTarget::strict("proxy/dispatch_route.rs"),
    BoundaryTarget::strict("proxy/error.rs"),
    BoundaryTarget::strict("proxy/establishment_plan.rs"),
    BoundaryTarget::strict("proxy/socks4_proto.rs"),
    BoundaryTarget::strict("proxy/socks5_proto.rs"),
    BoundaryTarget::strict("wasmtime/policy_core.rs"),
    // Pure HTTP parsing, validation, signatures, caching, cookies, redirects, retry, and crypto
    BoundaryTarget::strict("cache/headers.rs"),
    BoundaryTarget::strict("cache/policy.rs"),
    BoundaryTarget::strict("chunk_download/machine"),
    BoundaryTarget::strict("chunk_download/validator.rs"),
    BoundaryTarget::strict("content_range.rs"),
    BoundaryTarget::strict("cookie/date.rs"),
    BoundaryTarget::strict("cookie/matching.rs"),
    BoundaryTarget::strict("cookie/parse.rs"),
    BoundaryTarget::strict("digest_fields.rs"),
    BoundaryTarget::strict("forwarded.rs"),
    BoundaryTarget::strict("h2_h3_field_policy.rs"),
    BoundaryTarget::strict("http_date.rs"),
    BoundaryTarget::strict("http_field.rs"),
    BoundaryTarget::strict("link.rs"),
    BoundaryTarget::strict("message_framing.rs"),
    BoundaryTarget::strict("message_signatures"),
    BoundaryTarget::strict("problem.rs"),
    BoundaryTarget::strict("redirect.rs"),
    BoundaryTarget::strict("retry.rs"),
    BoundaryTarget::strict("sha256.rs"),
    BoundaryTarget::strict("structured_fields"),
];

/// Async driver modules whose production code must remain
/// `#![forbid(unsafe_code)]` and free of direct async runtime, reactor, or
/// blocking threadpool crate imports (`tokio*`, `smol`, `compio*`, `async_io`,
/// `async_net`, `blocking`), routing all runtime hooks through `crate::runtime`.
const RUNTIME_ISOLATED_TARGETS: &[BoundaryTarget] =
    &[BoundaryTarget::runtime_isolated("dns/driver/pool")];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InstantAllowEntry {
    /// Path relative to `crates/aioduct/src/`.
    rel_path: &'static str,
    /// `true` if this file may sample ambient `std::time::Instant::now()` or
    /// `tokio::time::Instant::now()`. `false` restricts the file to type-only
    /// references (value conversions or third-party QUIC/observer boundaries)
    /// with zero ambient `now()` / `elapsed()` reads.
    allow_ambient_now: bool,
}

impl InstantAllowEntry {
    const fn ambient_now(rel_path: &'static str) -> Self {
        Self {
            rel_path,
            allow_ambient_now: true,
        }
    }

    const fn type_only(rel_path: &'static str) -> Self {
        Self {
            rel_path,
            allow_ambient_now: false,
        }
    }
}

/// Exhaustive, sorted allowlist of production files under `crates/aioduct/src/`
/// permitted to reference `std::time::Instant` or `tokio::time::Instant`.
///
/// Every other production module must stay on `MonoTime` / `MonoClock` /
/// `RuntimeCompletion::now()`. Stale or over-broad entries fail the gate so
/// this boundary only tightens over time.
const PRODUCTION_INSTANT_ALLOWLIST: &[InstantAllowEntry] = &[
    // Clock foundation and process-global monotonic timeline
    InstantAllowEntry::ambient_now("clock/mod.rs"),
    InstantAllowEntry::ambient_now("clock/mono.rs"),
    // Pure `Timeline` value adapter (type-only; ambient reads forbidden)
    InstantAllowEntry::type_only("core/time.rs"),
    // `quinn-proto` boundary fields in DNS-over-QUIC/DoH3 driver (type-only)
    InstantAllowEntry::type_only("dns/driver/quic.rs"),
    // Public `observer::Instant::as_precise() -> Option<std::time::Instant>`
    // (ambient sampling routes through `crate::clock::precise_now()`)
    InstantAllowEntry::type_only("observer.rs"),
    // `quinn-proto` monotonic bridge & connection/endpoint boundary
    InstantAllowEntry::ambient_now("quic/bridge.rs"),
    InstantAllowEntry::type_only("quic/connection.rs"),
    InstantAllowEntry::type_only("quic/endpoint.rs"),
    // Built-in OS/Tokio monotonic timer adapters
    InstantAllowEntry::ambient_now("runtime/time.rs"),
    InstantAllowEntry::ambient_now("runtime/tokio_rt.rs"),
];

pub(crate) fn run(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut root = PathBuf::from(".");

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--root" => {
                let value = args
                    .next()
                    .filter(|val| !val.is_empty())
                    .ok_or_else(|| "flag `--root` requires a non-empty path".to_owned())?;
                root = PathBuf::from(value);
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` (run `--help` for usage)"
                ));
            }
        }
    }

    let (pure_summary, driver_summary) =
        check_all_repo_boundaries(&root, PURE_SANS_IO_TARGETS, RUNTIME_ISOLATED_TARGETS)?;
    let instant_summary = check_instant_allowlist(&root, PRODUCTION_INSTANT_ALLOWLIST)?;
    println!(
        "verified {} pure Sans-IO {} ({} production {}), {} runtime-isolated driver {} ({} production {}), and {} Instant-boundary {} ({} ambient-now, {} type-only) across {} production {}",
        pure_summary.targets_checked,
        plural(pure_summary.targets_checked, "target", "targets"),
        pure_summary.files_checked,
        plural(pure_summary.files_checked, "file", "files"),
        driver_summary.targets_checked,
        plural(driver_summary.targets_checked, "target", "targets"),
        driver_summary.files_checked,
        plural(driver_summary.files_checked, "file", "files"),
        instant_summary.allowlisted_files,
        plural(instant_summary.allowlisted_files, "file", "files"),
        instant_summary.ambient_now_files,
        instant_summary.type_only_files,
        instant_summary.production_files_checked,
        plural(instant_summary.production_files_checked, "file", "files"),
    );
    Ok(())
}

fn plural<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

fn print_help() {
    eprintln!(
        "\
Usage: cargo xtask check-sans-io-boundaries [--root <PATH>]

Verify registered boundary-checked modules and crate-wide `Instant`
quarantine under `crates/aioduct/src/` (scanning production code and
excluding `#[cfg(test)]`, `#[cfg(feature = \"__fuzz\")]`, and test/fuzz files):
  1. Pure Sans-IO modules: exist on disk with no duplicate or overlapping
     registry entries, explicitly declare leading `#![forbid(unsafe_code)]`,
     and contain no `unsafe`, ambient clocks, ambient entropy, async runtimes,
     OS/FFI crates, OS I/O, `#[path]` / `#![path]`, `include!`, or unscanned
     external submodules.
  2. Runtime-isolated driver modules: exist on disk with no duplicate or
     overlapping registry entries, explicitly declare leading
     `#![forbid(unsafe_code)]`, and contain no `unsafe`, `#[path]` / `#![path]`,
     `include!`, unscanned external submodules, or direct async
     runtime/reactor/blocking crate references (`tokio*`, `smol`, `compio*`,
     `async_io`, `async_net`, `blocking`).
  3. Crate-wide `std::time::Instant` / `tokio::time::Instant` quarantine:
     walks every production module reachable from `crates/aioduct/src/lib.rs`,
     rejects any production `std::time::Instant` or `tokio::time::Instant`
     import or path outside `PRODUCTION_INSTANT_ALLOWLIST`, forbids ambient
     `::now` / `::elapsed` / `.elapsed()` in type-only allowlisted files, and
     rejects stale or over-broad allowlist entries."
    );
}

fn format_violations(mut violations: Vec<String>) -> String {
    violations.sort();
    violations.dedup();
    format!(
        "Boundary check failed with {} violation(s):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    )
}

fn check_all_repo_boundaries(
    root: &Path,
    pure_targets: &[BoundaryTarget],
    driver_targets: &[BoundaryTarget],
) -> Result<(BoundaryCheckSummary, BoundaryCheckSummary), String> {
    let mut combined = Vec::with_capacity(pure_targets.len() + driver_targets.len());
    combined.extend_from_slice(pure_targets);
    combined.extend_from_slice(driver_targets);

    let mut violations = Vec::new();
    validate_target_registry(&combined, &mut violations);

    let pure_summary = scan_target_group(root, pure_targets, &mut violations)?;
    let driver_summary = scan_target_group(root, driver_targets, &mut violations)?;

    if violations.is_empty() {
        Ok((pure_summary, driver_summary))
    } else {
        Err(format_violations(violations))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct BoundaryCheckSummary {
    targets_checked: usize,
    files_checked: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct InstantAuditSummary {
    production_files_checked: usize,
    allowlisted_files: usize,
    ambient_now_files: usize,
    type_only_files: usize,
}

struct ResolvedTarget {
    target: BoundaryTarget,
    root_file: PathBuf,
    files: Vec<PathBuf>,
}

#[cfg(test)]
fn check_repo_boundaries(
    root: &Path,
    targets: &[BoundaryTarget],
) -> Result<BoundaryCheckSummary, String> {
    let mut violations = Vec::new();
    validate_target_registry(targets, &mut violations);
    let summary = scan_target_group(root, targets, &mut violations)?;
    if violations.is_empty() {
        Ok(summary)
    } else {
        Err(format_violations(violations))
    }
}

fn scan_target_group(
    root: &Path,
    targets: &[BoundaryTarget],
    violations: &mut Vec<String>,
) -> Result<BoundaryCheckSummary, String> {
    let src_root = root.join(AIODUCT_SRC_REL);
    let mut resolved_targets = Vec::with_capacity(targets.len());
    let mut all_scanned_files = BTreeSet::new();

    for &target in targets {
        if let Some(resolved) = resolve_target(&src_root, target, violations)? {
            for file in &resolved.files {
                all_scanned_files.insert(file.clone());
            }
            resolved_targets.push(resolved);
        }
    }

    let mut files_checked = 0usize;
    for resolved in &resolved_targets {
        for file in &resolved.files {
            let content = fs::read_to_string(file)
                .map_err(|err| format!("failed to read `{}`: {err}", file.display()))?;
            let display_file = file
                .strip_prefix(root)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");

            let tokens = tokenize_rust(&content);
            let prod_tokens = filter_production_tokens(&tokens);
            files_checked += 1;

            if *file == resolved.root_file && !has_root_forbid_unsafe_code(&prod_tokens) {
                violations.push(format!(
                    "{display_file}:1: missing leading root `#![forbid(unsafe_code)]` attribute"
                ));
            }

            let file_mod_path = file_module_path(&src_root, file);
            let ctx = ScanContext {
                src_root: &src_root,
                display_file: &display_file,
                target: resolved.target,
                scanned_files: &all_scanned_files,
            };
            scan_production_tokens(&ctx, &file_mod_path, &prod_tokens, violations);
        }
    }

    Ok(BoundaryCheckSummary {
        targets_checked: targets.len(),
        files_checked,
    })
}

fn validate_target_registry(targets: &[BoundaryTarget], violations: &mut Vec<String>) {
    let mut normalized: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut dir_prefixes: Vec<String> = Vec::new();

    for target in targets {
        let rel = target.rel_path.trim_end_matches('/');
        if rel.is_empty()
            || Path::new(rel)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            violations.push(format!(
                "{AIODUCT_SRC_REL}/{}:1: invalid registry path",
                target.rel_path
            ));
            continue;
        }
        if normalized.insert(rel.to_owned(), target.rel_path).is_some() {
            violations.push(format!(
                "{AIODUCT_SRC_REL}/{rel}:1: duplicate registered boundary target"
            ));
            continue;
        }
        if !rel.ends_with(".rs") {
            dir_prefixes.push(rel.to_owned());
        }
    }

    for dir in &dir_prefixes {
        let prefix = format!("{dir}/");
        for other in normalized.keys() {
            if other != dir && other.starts_with(&prefix) {
                violations.push(format!(
                    "{AIODUCT_SRC_REL}/{other}:1: registered boundary target overlaps directory target `{dir}`"
                ));
            }
        }
    }
}

fn resolve_target(
    src_root: &Path,
    target: BoundaryTarget,
    violations: &mut Vec<String>,
) -> Result<Option<ResolvedTarget>, String> {
    let target_path = src_root.join(target.rel_path);
    let display_target = format!("{AIODUCT_SRC_REL}/{}", target.rel_path);
    let kind = target.registry_kind_label();

    if target.rel_path.ends_with(".rs") {
        if !target_path.is_file() {
            violations.push(format!(
                "{display_target}:1: registered {kind} file does not exist"
            ));
            return Ok(None);
        }
        return Ok(Some(ResolvedTarget {
            target,
            root_file: target_path.clone(),
            files: vec![target_path],
        }));
    }

    if !target_path.is_dir() {
        violations.push(format!(
            "{display_target}:1: registered {kind} directory does not exist"
        ));
        return Ok(None);
    }
    let mod_rs = target_path.join("mod.rs");
    if !mod_rs.is_file() {
        violations.push(format!(
            "{display_target}/mod.rs:1: registered {kind} directory is missing `mod.rs`"
        ));
        return Ok(None);
    }
    let mut collected = Vec::new();
    collect_production_rs_files(&target_path, &mut collected)?;
    collected.sort();
    Ok(Some(ResolvedTarget {
        target,
        root_file: mod_rs,
        files: collected,
    }))
}

fn file_module_path(src_root: &Path, file: &Path) -> Vec<String> {
    let rel = file.strip_prefix(src_root).unwrap_or(file);
    let mut parts: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str().map(str::to_owned),
            _ => None,
        })
        .collect();

    if let Some(last) = parts.pop() {
        if last == "mod.rs" || last == "lib.rs" {
            // Directory module or crate root keeps its parent segments.
        } else if let Some(stem) = last.strip_suffix(".rs") {
            parts.push(stem.to_owned());
        } else {
            parts.push(last);
        }
    }

    parts
}

fn collect_production_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory `{}`: {err}", dir.display()))?;

    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in `{}`: {err}", dir.display()))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if path.is_dir() {
            if is_skipped_test_or_fuzz_dir(name) {
                continue;
            }
            collect_production_rs_files(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && !is_skipped_test_or_fuzz_file(name)
        {
            out.push(path);
        }
    }

    Ok(())
}

fn is_skipped_test_or_fuzz_dir(name: &str) -> bool {
    name == "tests"
        || name.ends_with("_tests")
        || name.starts_with("tests_")
        || name.contains("fuzz_harness")
}

fn is_skipped_test_or_fuzz_file(name: &str) -> bool {
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("tests_")
        || name.contains("fuzz_harness")
}

// ── Zero-dependency Rust lexer ───────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    Ident { text: String, raw: bool },
    Str(String),
    Char,
    Number,
    Lifetime,
    ColonColon,
    Punct(char),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    line: usize,
}

impl Token {
    fn is_punct(&self, expected: char) -> bool {
        self.kind == TokenKind::Punct(expected)
    }

    fn is_keyword(&self, expected: &str) -> bool {
        matches!(&self.kind, TokenKind::Ident { text, raw: false } if text == expected)
    }

    fn ident_text(&self) -> Option<&str> {
        match &self.kind {
            TokenKind::Ident { text, .. } => Some(text.as_str()),
            _ => None,
        }
    }
}

fn tokenize_rust(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];

        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Line comment (`// ...`)
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment (`/* ... /* ... */ ... */`)
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut depth = 1usize;
            i += 2;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Raw string (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
        if let Some((content, next_i, next_line)) = try_lex_raw_string(src, i, line) {
            tokens.push(Token {
                kind: TokenKind::Str(content),
                line,
            });
            i = next_i;
            line = next_line;
            continue;
        }

        // Raw identifier (`r#ident`)
        if b == b'r'
            && bytes.get(i + 1) == Some(&b'#')
            && let Some(first) = src[i + 2..].chars().next()
            && is_ident_start(first)
        {
            let start = i + 2;
            let end = scan_ident_end(src, start);
            tokens.push(Token {
                kind: TokenKind::Ident {
                    text: src[start..end].to_owned(),
                    raw: true,
                },
                line,
            });
            i = end;
            continue;
        }

        // Normal, byte, or C string literal (`"..."`, `b"..."`, `c"..."`)
        if b == b'"' || ((b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"')) {
            let start_line = line;
            let quote_idx = if b == b'"' { i } else { i + 1 };
            let (content, next_i, next_line) = lex_quoted_string(src, quote_idx, line);
            tokens.push(Token {
                kind: TokenKind::Str(content),
                line: start_line,
            });
            i = next_i;
            line = next_line;
            continue;
        }

        // Byte character literal (`b'x'`, `b'\''`, `b'\x7f'`)
        if b == b'b'
            && bytes.get(i + 1) == Some(&b'\'')
            && let Some(next_i) = try_lex_char_literal(src, i + 1)
        {
            tokens.push(Token {
                kind: TokenKind::Char,
                line,
            });
            i = next_i;
            continue;
        }

        // Character literal, raw lifetime (`'r#ident`), or lifetime (`'a`, `'static`)
        if b == b'\'' {
            if let Some(next_i) = try_lex_char_literal(src, i) {
                tokens.push(Token {
                    kind: TokenKind::Char,
                    line,
                });
                i = next_i;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'r')
                && bytes.get(i + 2) == Some(&b'#')
                && let Some(first) = src[i + 3..].chars().next()
                && is_ident_start(first)
            {
                let end = scan_ident_end(src, i + 3);
                tokens.push(Token {
                    kind: TokenKind::Lifetime,
                    line,
                });
                i = end;
                continue;
            }
            if let Some(first) = src[i + 1..].chars().next()
                && is_ident_start(first)
            {
                let end = scan_ident_end(src, i + 1);
                tokens.push(Token {
                    kind: TokenKind::Lifetime,
                    line,
                });
                i = end;
                continue;
            }
            tokens.push(Token {
                kind: TokenKind::Punct('\''),
                line,
            });
            i += 1;
            continue;
        }

        // Numeric literal (`0xdead_beef_u64`, `1.5e-3f64`, `42usize`, `123suffix`)
        if b.is_ascii_digit() {
            let end = scan_number_end(src, i);
            tokens.push(Token {
                kind: TokenKind::Number,
                line,
            });
            i = end;
            continue;
        }

        // Double colon `::`
        if b == b':' && bytes.get(i + 1) == Some(&b':') {
            tokens.push(Token {
                kind: TokenKind::ColonColon,
                line,
            });
            i += 2;
            continue;
        }

        // Identifier or non-ASCII / punctuation char
        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        if is_ident_start(ch) {
            let end = scan_ident_end(src, i);
            tokens.push(Token {
                kind: TokenKind::Ident {
                    text: src[i..end].to_owned(),
                    raw: false,
                },
                line,
            });
            i = end;
            continue;
        }

        tokens.push(Token {
            kind: TokenKind::Punct(ch),
            line,
        });
        i += ch.len_utf8();
    }

    tokens
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn scan_ident_end(src: &str, start: usize) -> usize {
    let mut end = start;
    for ch in src[start..].chars() {
        if is_ident_continue(ch) {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    end
}

fn scan_number_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start;

    let is_radix = bytes[i] == b'0'
        && matches!(
            bytes.get(i + 1),
            Some(b'x' | b'X' | b'o' | b'O' | b'b' | b'B')
        );
    if is_radix {
        let is_hex = matches!(bytes[i + 1], b'x' | b'X');
        i += 2;
        while i < len {
            let b = bytes[i];
            if b == b'_' || b.is_ascii_digit() || (is_hex && b.is_ascii_hexdigit()) {
                i += 1;
            } else {
                break;
            }
        }
    } else {
        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
        // Decimal fraction only when `.` is followed by an ASCII digit (avoids
        // consuming `..` range operators or `.method()` calls on integers).
        if bytes.get(i) == Some(&b'.') && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            i += 2;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
        }
        // Optional decimal float exponent (`e` / `E`, optional `+`/`-`, digits).
        if matches!(bytes.get(i), Some(b'e' | b'E')) {
            let mut exp = i + 1;
            if matches!(bytes.get(exp), Some(b'+' | b'-')) {
                exp += 1;
            }
            if bytes.get(exp).is_some_and(u8::is_ascii_digit) {
                i = exp + 1;
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
            }
        }
    }

    // Consume any attached literal suffix (`u64`, `usize`, `f64`, custom suffix).
    if let Some(ch) = src[i..].chars().next()
        && is_ident_start(ch)
    {
        i = scan_ident_end(src, i);
    }

    i
}

fn try_lex_raw_string(src: &str, start: usize, mut line: usize) -> Option<(String, usize, usize)> {
    let bytes = src.as_bytes();
    let r_pos = match bytes[start] {
        b'r' => start,
        b'b' | b'c' if bytes.get(start + 1) == Some(&b'r') => start + 1,
        _ => return None,
    };

    let mut pos = r_pos + 1;
    while bytes.get(pos) == Some(&b'#') {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'"') {
        return None;
    }
    let hash_count = pos - (r_pos + 1);
    let content_start = pos + 1;
    let mut i = content_start;

    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hash_count && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hash_count {
                let content = src[content_start..i].to_owned();
                return Some((content, i + 1 + hash_count, line));
            }
        }
        i += 1;
    }

    Some((src[content_start..].to_owned(), bytes.len(), line))
}

fn lex_quoted_string(src: &str, quote_idx: usize, mut line: usize) -> (String, usize, usize) {
    let bytes = src.as_bytes();
    let mut i = quote_idx + 1;
    let mut out = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 1;
            if let Some(escaped) = src[i..].chars().next() {
                if escaped == '\n' {
                    line += 1;
                }
                out.push(escaped);
                i += escaped.len_utf8();
            }
            continue;
        }
        if b == b'"' {
            i += 1;
            break;
        }
        if b == b'\n' {
            line += 1;
            out.push('\n');
            i += 1;
            continue;
        }
        if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    (out, i, line)
}

fn try_lex_char_literal(src: &str, quote_idx: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    if bytes.get(quote_idx) != Some(&b'\'') {
        return None;
    }

    let next_idx = quote_idx + 1;
    if bytes.get(next_idx) == Some(&b'\\') {
        let mut i = next_idx + 1;
        // Skip the first escaped character (handles `'\''` and `'\\'`).
        let escaped = src[i..].chars().next()?;
        if escaped == '\n' || escaped == '\r' {
            return None;
        }
        i += escaped.len_utf8();
        while i < bytes.len() {
            match bytes[i] {
                b'\'' => return Some(i + 1),
                b'\n' | b'\r' => return None,
                _ => i += 1,
            }
        }
        return None;
    }

    let ch = src[next_idx..].chars().next()?;
    if ch == '\'' || ch == '\n' || ch == '\r' {
        return None;
    }
    let close_idx = next_idx + ch.len_utf8();
    (bytes.get(close_idx) == Some(&b'\'')).then_some(close_idx + 1)
}

// ── Test/fuzz `#[cfg(...)]` filtering ────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CfgTruth {
    /// Always false in production builds (`test` or `feature = "__fuzz"`).
    False,
    /// Always true in production builds (e.g. `not(test)`).
    True,
    /// Depends on target or non-fuzz feature flags.
    Unknown,
}

fn filter_production_tokens(tokens: &[Token]) -> Vec<Token> {
    let mut out = Vec::with_capacity(tokens.len());
    filter_slice(tokens, 0, tokens.len(), true, &mut out);
    out
}

fn filter_slice(
    tokens: &[Token],
    mut i: usize,
    end: usize,
    allow_inner_cfg: bool,
    out: &mut Vec<Token>,
) {
    let mut at_start = allow_inner_cfg;

    while i < end {
        // Leading inner attributes `#![...]` are only valid at the top of a
        // file or non-macro `{ ... }` block before any non-inner-attribute token.
        if at_start
            && tokens[i].is_punct('#')
            && i + 2 < end
            && tokens[i + 1].is_punct('!')
            && tokens[i + 2].is_punct('[')
        {
            let attr_end = skip_balanced(tokens, i + 2, end, '[', ']');
            if attr_end > i + 3 && tokens[attr_end - 1].is_punct(']') {
                if is_test_or_fuzz_cfg_attr(&tokens[i + 3..attr_end - 1]) {
                    return;
                }
                out.extend_from_slice(&tokens[i..attr_end]);
                i = attr_end;
                continue;
            }
            at_start = false;
            out.push(tokens[i].clone());
            i += 1;
            continue;
        }

        at_start = false;

        // Outer attribute `#[...]`
        if tokens[i].is_punct('#') && i + 1 < end && tokens[i + 1].is_punct('[') {
            let attr_end = skip_balanced(tokens, i + 1, end, '[', ']');
            if attr_end > i + 2 && tokens[attr_end - 1].is_punct(']') {
                if is_test_or_fuzz_cfg_attr(&tokens[i + 2..attr_end - 1]) {
                    i = skip_annotated_construct(tokens, attr_end, end);
                    continue;
                }
                out.extend_from_slice(&tokens[i..attr_end]);
                i = attr_end;
                continue;
            }
            out.push(tokens[i].clone());
            i += 1;
            continue;
        }

        // Recurse into `{ ... }` blocks so inner `#![cfg(test)]` only disables
        // the enclosing non-macro block, never sibling items or macro callers.
        if tokens[i].is_punct('{') {
            let preceded_by_macro = out.last().is_some_and(|t| t.is_punct('!'))
                || (out.len() >= 3
                    && out[out.len() - 3].is_keyword("macro_rules")
                    && out[out.len() - 2].is_punct('!'));
            let block_end = skip_balanced(tokens, i, end, '{', '}');
            out.push(tokens[i].clone());
            if block_end > i + 1 && tokens[block_end - 1].is_punct('}') {
                filter_slice(tokens, i + 1, block_end - 1, !preceded_by_macro, out);
                out.push(tokens[block_end - 1].clone());
            } else {
                filter_slice(tokens, i + 1, block_end, !preceded_by_macro, out);
            }
            i = block_end;
            continue;
        }

        // Recurse into `(...)` and `[...]` with inner attributes disabled so
        // macro arguments such as `stringify!(#![cfg(test)])` cannot abort the
        // enclosing block and outer `#[cfg(test)]` cannot escape past `)` / `]`.
        if tokens[i].is_punct('(') || tokens[i].is_punct('[') {
            let open = if tokens[i].is_punct('(') { '(' } else { '[' };
            let close = if open == '(' { ')' } else { ']' };
            let group_end = skip_balanced(tokens, i, end, open, close);
            out.push(tokens[i].clone());
            if group_end > i + 1 && tokens[group_end - 1].is_punct(close) {
                filter_slice(tokens, i + 1, group_end - 1, false, out);
                out.push(tokens[group_end - 1].clone());
            } else {
                filter_slice(tokens, i + 1, group_end, false, out);
            }
            i = group_end;
            continue;
        }

        out.push(tokens[i].clone());
        i += 1;
    }
}

fn is_test_or_fuzz_cfg_attr(attr_tokens: &[Token]) -> bool {
    if attr_tokens.len() < 3 || !attr_tokens[0].is_keyword("cfg") || !attr_tokens[1].is_punct('(') {
        return false;
    }
    let close = skip_balanced(attr_tokens, 1, attr_tokens.len(), '(', ')');
    if close <= 2 || !attr_tokens[close - 1].is_punct(')') {
        return false;
    }
    let (val, _) = eval_cfg_predicate(&attr_tokens[2..close - 1], 0);
    val == CfgTruth::False
}

fn eval_cfg_predicate(tokens: &[Token], idx: usize) -> (CfgTruth, usize) {
    let Some(first) = tokens.get(idx) else {
        return (CfgTruth::Unknown, idx);
    };
    let Some(name) = first.ident_text() else {
        return (CfgTruth::Unknown, idx + 1);
    };

    if matches!(name, "all" | "any" | "not") && tokens.get(idx + 1).is_some_and(|t| t.is_punct('('))
    {
        let mut cursor = idx + 2;
        let mut args = Vec::new();
        while cursor < tokens.len() && !tokens[cursor].is_punct(')') {
            let (arg_val, next) = eval_cfg_predicate(tokens, cursor);
            args.push(arg_val);
            cursor = if next > cursor { next } else { cursor + 1 };
            if tokens.get(cursor).is_some_and(|t| t.is_punct(',')) {
                cursor += 1;
            }
        }
        if tokens.get(cursor).is_some_and(|t| t.is_punct(')')) {
            cursor += 1;
        }

        let result = match name {
            "not" => match args.first().copied().unwrap_or(CfgTruth::Unknown) {
                CfgTruth::True => CfgTruth::False,
                CfgTruth::False => CfgTruth::True,
                CfgTruth::Unknown => CfgTruth::Unknown,
            },
            "all" => {
                if args.contains(&CfgTruth::False) {
                    CfgTruth::False
                } else if !args.is_empty() && args.iter().all(|&v| v == CfgTruth::True) {
                    CfgTruth::True
                } else {
                    CfgTruth::Unknown
                }
            }
            "any" => {
                if args.contains(&CfgTruth::True) {
                    CfgTruth::True
                } else if !args.is_empty() && args.iter().all(|&v| v == CfgTruth::False) {
                    CfgTruth::False
                } else {
                    CfgTruth::Unknown
                }
            }
            _ => CfgTruth::Unknown,
        };
        return (result, cursor);
    }

    if name == "test" {
        return (CfgTruth::False, idx + 1);
    }

    if tokens.get(idx + 1).is_some_and(|t| t.is_punct('=')) {
        let val = if name == "feature"
            && let Some(Token {
                kind: TokenKind::Str(feature),
                ..
            }) = tokens.get(idx + 2)
            && feature == "__fuzz"
        {
            CfgTruth::False
        } else {
            CfgTruth::Unknown
        };
        return (val, (idx + 3).min(tokens.len()));
    }

    // Consume balanced `(...)` after any unknown predicate (e.g. `foo(test)`)
    // so tokens inside cannot leak into an outer `all(...)` / `any(...)`.
    if tokens.get(idx + 1).is_some_and(|t| t.is_punct('(')) {
        let close = skip_balanced(tokens, idx + 1, tokens.len(), '(', ')');
        return (CfgTruth::Unknown, close);
    }

    (CfgTruth::Unknown, idx + 1)
}

fn skip_annotated_construct(tokens: &[Token], mut i: usize, end: usize) -> usize {
    // Skip chained outer attributes (`#[doc(hidden)]`, `#[allow(...)]`, etc.).
    while i + 1 < end && tokens[i].is_punct('#') && tokens[i + 1].is_punct('[') {
        i = skip_balanced(tokens, i + 1, end, '[', ']');
    }
    if i >= end {
        return end;
    }

    // Peek past visibility and item qualifiers to classify the construct.
    let mut head = i;
    if head < end && tokens[head].is_keyword("pub") {
        head += 1;
        if head < end && tokens[head].is_punct('(') {
            head = skip_balanced(tokens, head, end, '(', ')');
        }
    }
    let mut saw_extern = false;
    while head < end {
        if tokens[head].is_keyword("default")
            || tokens[head].is_keyword("async")
            || tokens[head].is_keyword("unsafe")
        {
            head += 1;
            continue;
        }
        if tokens[head].is_keyword("extern") {
            saw_extern = true;
            head += 1;
            if head < end && matches!(tokens[head].kind, TokenKind::Str(_)) {
                head += 1;
            }
            continue;
        }
        break;
    }

    #[derive(Clone, Copy)]
    enum SkipKind {
        SemicolonItem,
        BlockOrSemicolonItem,
        MemberOrStmt,
    }

    let kind = if head < end {
        if tokens[head].is_keyword("use")
            || tokens[head].is_keyword("type")
            || tokens[head].is_keyword("static")
            || tokens[head].is_keyword("let")
            || (saw_extern && tokens[head].is_keyword("crate"))
        {
            SkipKind::SemicolonItem
        } else if tokens[head].is_keyword("const") {
            let is_const_block_or_fn = tokens.get(head + 1).is_some_and(|t| {
                t.is_keyword("fn")
                    || t.is_keyword("unsafe")
                    || t.is_keyword("extern")
                    || t.is_punct('{')
            });
            if is_const_block_or_fn {
                SkipKind::BlockOrSemicolonItem
            } else {
                SkipKind::SemicolonItem
            }
        } else if tokens[head].is_keyword("fn")
            || tokens[head].is_keyword("mod")
            || tokens[head].is_keyword("struct")
            || tokens[head].is_keyword("enum")
            || tokens[head].is_keyword("union")
            || tokens[head].is_keyword("trait")
            || tokens[head].is_keyword("impl")
            || tokens[head].is_keyword("macro_rules")
            || tokens[head].is_punct('{')
        {
            SkipKind::BlockOrSemicolonItem
        } else {
            SkipKind::MemberOrStmt
        }
    } else {
        SkipKind::MemberOrStmt
    };

    // Control-flow statements (`if a < b {}`, `while a < b {}`, etc.) never
    // carry top-level type generic argument lists; disabling `try_skip_type_generics`
    // prevents `< ... >` spans across statements from swallowing production blocks.
    let allow_type_generics = head < end
        && !matches!(
            tokens[head].ident_text(),
            Some("if" | "while" | "match" | "for" | "return" | "break" | "loop")
                if !matches!(tokens[head].kind, TokenKind::Ident { raw: true, .. })
        );

    // Generic angle-bracket depth is tracked only for `BlockOrSemicolonItem`,
    // where `<...>` before the item body is unambiguously generic syntax.
    let mut angle_depth = 0usize;

    while i < end {
        // Skip two-character arrows and comparisons (`->`, `=>`, `<=`, `>=`) so
        // their `<` / `>` characters do not corrupt generic scanning.
        if (tokens[i].is_punct('-') || tokens[i].is_punct('='))
            && i + 1 < end
            && tokens[i + 1].is_punct('>')
        {
            i += 2;
            continue;
        }
        if (tokens[i].is_punct('<') || tokens[i].is_punct('>'))
            && i + 1 < end
            && tokens[i + 1].is_punct('=')
        {
            i += 2;
            continue;
        }

        if tokens[i].is_punct('<') {
            match kind {
                SkipKind::BlockOrSemicolonItem => {
                    angle_depth += 1;
                    i += 1;
                }
                SkipKind::MemberOrStmt => {
                    if allow_type_generics
                        && let Some(after_generics) = try_skip_type_generics(tokens, i, end)
                    {
                        i = after_generics;
                    } else {
                        i += 1;
                    }
                }
                SkipKind::SemicolonItem => {
                    i += 1;
                }
            }
            continue;
        }
        if tokens[i].is_punct('>') {
            if matches!(kind, SkipKind::BlockOrSemicolonItem) {
                angle_depth = angle_depth.saturating_sub(1);
            }
            i += 1;
            continue;
        }

        if tokens[i].is_punct('(') {
            i = skip_balanced(tokens, i, end, '(', ')');
            continue;
        }
        if tokens[i].is_punct('[') {
            i = skip_balanced(tokens, i, end, '[', ']');
            continue;
        }
        if tokens[i].is_punct('{') {
            i = skip_balanced(tokens, i, end, '{', '}');
            match kind {
                SkipKind::SemicolonItem => continue,
                SkipKind::BlockOrSemicolonItem => {
                    if angle_depth > 0 {
                        // Const-generic expression `{ 1 }` inside `<...>` is not
                        // the item body.
                        continue;
                    }
                    return i;
                }
                SkipKind::MemberOrStmt => {
                    if i < end && tokens[i].is_keyword("else") {
                        i += 1;
                        continue;
                    }
                    if i < end && (tokens[i].is_punct(',') || tokens[i].is_punct(';')) {
                        i += 1;
                    }
                    return i;
                }
            }
        }
        if tokens[i].is_punct(';') {
            return i + 1;
        }
        if matches!(kind, SkipKind::MemberOrStmt) {
            if tokens[i].is_punct(',') {
                return i + 1;
            }
            if tokens[i].is_punct('}') || tokens[i].is_punct(')') || tokens[i].is_punct(']') {
                return i;
            }
        }
        i += 1;
    }

    end
}

#[derive(Clone, Copy)]
enum GroupSemicolonPolicy {
    Allow,
    Forbid,
}

fn is_callable_type_ident(ident: &str) -> bool {
    matches!(
        ident,
        "Fn" | "FnMut" | "FnOnce" | "AsyncFn" | "AsyncFnMut" | "AsyncFnOnce" | "fn"
    )
}

/// Bounded lookahead for generic argument lists `<...>` inside `MemberOrStmt`
/// (e.g., `HashMap<String, Instant>` or `Box<dyn Fn(u8) -> Instant>`).
///
/// Returns `Some(next_idx)` only when a balanced closing `>` exists without
/// crossing expression/delimiter tokens that cannot appear directly in type
/// generics, so comparisons like `#[cfg(test)] a < b,` never swallow following
/// production items.
fn try_skip_type_generics(tokens: &[Token], start: usize, end: usize) -> Option<usize> {
    if !tokens.get(start).is_some_and(|t| t.is_punct('<')) {
        return None;
    }

    let mut depth = 1usize;
    let mut cursor = start + 1;

    while cursor < end && depth > 0 {
        let tok = &tokens[cursor];

        // `->` is valid inside `Fn(...) -> R` trait bounds.
        if tok.is_punct('-') && cursor + 1 < end && tokens[cursor + 1].is_punct('>') {
            cursor += 2;
            continue;
        }

        // `=>`, `==`, `<=`, `>=` cannot appear directly inside type generics.
        if cursor + 1 < end {
            let next = &tokens[cursor + 1];
            if (tok.is_punct('=') && (next.is_punct('>') || next.is_punct('=')))
                || ((tok.is_punct('<') || tok.is_punct('>')) && next.is_punct('='))
            {
                return None;
            }
        }

        // Delimiters, single `:`, and `.` cannot appear directly inside generic arguments.
        if tok.is_punct(';')
            || tok.is_punct('}')
            || tok.is_punct(')')
            || tok.is_punct(']')
            || tok.is_punct(':')
            || tok.is_punct('.')
        {
            return None;
        }

        // Control-flow keywords cannot appear directly inside type generics.
        if matches!(
            tok.ident_text(),
            Some(
                "if" | "else"
                    | "match"
                    | "loop"
                    | "while"
                    | "return"
                    | "break"
                    | "continue"
                    | "let"
            )
        ) && !matches!(tok.kind, TokenKind::Ident { raw: true, .. })
        {
            return None;
        }

        if tok.is_punct('(') {
            // Allow tuple types and callable trait/fn signatures, but reject
            // ordinary calls `ident(...)` and parenthesized calls `)(` / `](` / `}(`.
            if cursor > start + 1 {
                let prev = &tokens[cursor - 1];
                if prev.is_punct(')') || prev.is_punct(']') || prev.is_punct('}') {
                    return None;
                }
                if let Some(prev_ident) = prev.ident_text()
                    && !is_callable_type_ident(prev_ident)
                {
                    return None;
                }
            }
            let next = skip_balanced(tokens, cursor, end, '(', ')');
            if next <= cursor + 1
                || !tokens[next - 1].is_punct(')')
                || !is_safe_type_generic_group(
                    &tokens[cursor + 1..next - 1],
                    GroupSemicolonPolicy::Forbid,
                )
            {
                return None;
            }
            cursor = next;
            continue;
        }

        if tok.is_punct('[') {
            let next = skip_balanced(tokens, cursor, end, '[', ']');
            if next <= cursor + 1
                || !tokens[next - 1].is_punct(']')
                || !is_safe_type_generic_group(
                    &tokens[cursor + 1..next - 1],
                    GroupSemicolonPolicy::Allow,
                )
            {
                return None;
            }
            cursor = next;
            continue;
        }

        if tok.is_punct('{') {
            // Const-generic blocks inside `<...>` only appear directly after
            // `<`, `,`, or `=`.
            let prev_is_arg_delim = cursor > start
                && (tokens[cursor - 1].is_punct('<')
                    || tokens[cursor - 1].is_punct(',')
                    || tokens[cursor - 1].is_punct('='));
            if !prev_is_arg_delim {
                return None;
            }
            let next = skip_balanced(tokens, cursor, end, '{', '}');
            if next <= cursor + 1
                || !tokens[next - 1].is_punct('}')
                || !is_safe_type_generic_group(
                    &tokens[cursor + 1..next - 1],
                    GroupSemicolonPolicy::Forbid,
                )
            {
                return None;
            }
            cursor = next;
            continue;
        }

        if tok.is_punct('<') {
            depth += 1;
            cursor += 1;
            continue;
        }

        if tok.is_punct('>') {
            depth -= 1;
            cursor += 1;
            continue;
        }

        cursor += 1;
    }

    if depth != 0 {
        return None;
    }

    // Require the token immediately following the outermost `>` to be a valid
    // type-generic continuation or delimiter (rejecting comparison and shift
    // tails such as `a > -1`, `a > !0`, `a >> 1`, `a >>= 1`, `a > ::core::...`,
    // `a > d`, or `a > 0`).
    if let Some(after) = tokens.get(cursor) {
        let is_valid_type_follow = matches!(
            after.kind,
            TokenKind::Punct(',' | ';' | ')' | ']' | '}' | '+' | '=' | '?')
        ) || (after.is_punct('-')
            && tokens.get(cursor + 1).is_some_and(|t| t.is_punct('>')))
            || after.is_keyword("as")
            || after.is_keyword("where");
        if !is_valid_type_follow {
            return None;
        }
    }

    Some(cursor)
}

/// Rejects expression statements, control flow, macro invocations, and ordinary
/// or parenthesized calls inside nested `(...)`, `[...]`, or `{...}` groups
/// scanned by `try_skip_type_generics`, ensuring comparison expressions like
/// `(#[cfg(test)] a < b, { tokio::spawn(...) }, a > -1)` cannot be swallowed.
fn is_safe_type_generic_group(inner: &[Token], semicolons: GroupSemicolonPolicy) -> bool {
    for (idx, tok) in inner.iter().enumerate() {
        if (matches!(semicolons, GroupSemicolonPolicy::Forbid) && tok.is_punct(';'))
            || tok.is_punct('!')
        {
            return false;
        }
        if !matches!(tok.kind, TokenKind::Ident { raw: true, .. })
            && matches!(
                tok.ident_text(),
                Some(
                    "if" | "else"
                        | "match"
                        | "loop"
                        | "while"
                        | "for"
                        | "return"
                        | "break"
                        | "continue"
                        | "let"
                        | "async"
                        | "await"
                        | "unsafe"
                        | "mod"
                        | "use"
                        | "extern"
                )
            )
        {
            return false;
        }
        if tok.is_punct('(') && idx > 0 {
            let prev = &inner[idx - 1];
            if prev.is_punct(')') || prev.is_punct(']') || prev.is_punct('}') {
                return false;
            }
            if let Some(prev_ident) = prev.ident_text()
                && !is_callable_type_ident(prev_ident)
            {
                return false;
            }
        }
    }
    true
}

fn skip_balanced(tokens: &[Token], start: usize, end: usize, open: char, close: char) -> usize {
    let mut depth = 1usize;
    let mut i = start + 1;
    while i < end && depth > 0 {
        if tokens[i].is_punct(open) {
            depth += 1;
        } else if tokens[i].is_punct(close) {
            depth -= 1;
        }
        i += 1;
    }
    i
}

// ── Leading `#![forbid(unsafe_code)]` check ──────────────────────────────────

fn has_root_forbid_unsafe_code(tokens: &[Token]) -> bool {
    let mut i = 0usize;

    while i + 2 < tokens.len()
        && tokens[i].is_punct('#')
        && tokens[i + 1].is_punct('!')
        && tokens[i + 2].is_punct('[')
    {
        let attr_end = skip_balanced(tokens, i + 2, tokens.len(), '[', ']');
        if attr_end <= i + 3 || !tokens[attr_end - 1].is_punct(']') {
            return false;
        }
        if is_forbid_unsafe_code_attr(&tokens[i + 3..attr_end - 1]) {
            return true;
        }
        i = attr_end;
    }

    false
}

fn is_forbid_unsafe_code_attr(attr_tokens: &[Token]) -> bool {
    if attr_tokens.len() < 4
        || !attr_tokens[0].is_keyword("forbid")
        || !attr_tokens[1].is_punct('(')
    {
        return false;
    }
    let close = skip_balanced(attr_tokens, 1, attr_tokens.len(), '(', ')');
    if close <= 2 || !attr_tokens[close - 1].is_punct(')') || close != attr_tokens.len() {
        return false;
    }

    attr_tokens[2..close - 1]
        .split(|tok| tok.is_punct(','))
        .any(|item| item.len() == 1 && item[0].is_keyword("unsafe_code"))
}

// ── Production boundary rule scanner ─────────────────────────────────────────

struct ScanContext<'a> {
    src_root: &'a Path,
    display_file: &'a str,
    target: BoundaryTarget,
    scanned_files: &'a BTreeSet<PathBuf>,
}

#[derive(Debug)]
struct UsePath {
    segments: Vec<String>,
    aliased: bool,
    alias: Option<String>,
    line: usize,
}

impl UsePath {
    fn bound_name(&self) -> Option<&str> {
        if let Some(alias) = self.alias.as_deref() {
            return (alias != "_").then_some(alias);
        }
        let last = self.segments.last()?.as_str();
        (last != "*").then_some(last)
    }
}

fn scan_production_tokens(
    ctx: &ScanContext<'_>,
    file_mod_path: &[String],
    tokens: &[Token],
    violations: &mut Vec<String>,
) {
    let display_file = ctx.display_file;
    let target = ctx.target;
    let len = tokens.len();

    let mut mod_stack = file_mod_path.to_vec();
    let mut brace_pushed_mod: Vec<bool> = Vec::new();
    let mut pending_inline_mod: Option<String> = None;
    let mut i = 0usize;

    while i < len {
        // Track inline `mod name { ... }` nesting for accurate `super::` and
        // nested external `mod` resolution.
        if tokens[i].is_punct('{') {
            if let Some(name) = pending_inline_mod.take() {
                mod_stack.push(name);
                brace_pushed_mod.push(true);
            } else {
                brace_pushed_mod.push(false);
            }
            i += 1;
            continue;
        }
        if tokens[i].is_punct('}') {
            if brace_pushed_mod.pop() == Some(true) {
                mod_stack.pop();
            }
            i += 1;
            continue;
        }

        // Check outer attributes for `#[path = ...]` / `#[cfg_attr(..., path = ...)]`,
        // Rust 2024 `#[unsafe(...)]`, `include!(...)`, and forbidden crate attribute
        // paths (e.g. `#[tokio::main]`, `#[compio::main]`, `#[cfg_attr(..., tokio::main)]`).
        if tokens[i].is_punct('#') && i + 1 < len && tokens[i + 1].is_punct('[') {
            let attr_end = skip_balanced(tokens, i + 1, len, '[', ']');
            if attr_end > i + 2 && tokens[attr_end - 1].is_punct(']') {
                let inner = &tokens[i + 2..attr_end - 1];
                if attr_contains_path_override(inner) {
                    violations.push(format!(
                        "{display_file}:{}: forbidden `#[path]` attribute in {}",
                        tokens[i].line,
                        target.module_kind_label()
                    ));
                }
                scan_attr_tokens(display_file, inner, target, violations);
                i = attr_end;
                continue;
            }
            i += 1;
            continue;
        }

        // Check inner `#![...]` attributes for `#![path = ...]`, `unsafe(...)`,
        // `include!(...)`, and forbidden crate attribute paths before skipping.
        if tokens[i].is_punct('#')
            && i + 2 < len
            && tokens[i + 1].is_punct('!')
            && tokens[i + 2].is_punct('[')
        {
            let attr_end = skip_balanced(tokens, i + 2, len, '[', ']');
            if attr_end > i + 3 && tokens[attr_end - 1].is_punct(']') {
                let inner = &tokens[i + 3..attr_end - 1];
                if attr_contains_path_override(inner) {
                    violations.push(format!(
                        "{display_file}:{}: forbidden `#![path]` attribute in {}",
                        tokens[i].line,
                        target.module_kind_label()
                    ));
                }
                scan_attr_tokens(display_file, inner, target, violations);
                i = attr_end;
                continue;
            }
            i += 1;
            continue;
        }

        // Production `mod <ident>;` / inline `mod <ident> { ... }`
        if tokens[i].is_keyword("mod")
            && let Some(name_tok) = tokens.get(i + 1)
            && let Some(mod_name) = name_tok.ident_text()
        {
            if tokens.get(i + 2).is_some_and(|t| t.is_punct(';')) {
                check_external_mod(ctx, &mod_stack, mod_name, name_tok.line, violations);
                i += 3;
                continue;
            }
            if tokens.get(i + 2).is_some_and(|t| t.is_punct('{')) {
                pending_inline_mod = Some(mod_name.to_owned());
                i += 2;
                continue;
            }
        }

        // Parse full `use` statements (including nested grouped trees) while
        // ignoring Rust 2024 precise capturing `use<'a>`.
        if tokens[i].is_keyword("use")
            && tokens.get(i + 1).is_some_and(|next| {
                matches!(
                    next.kind,
                    TokenKind::ColonColon | TokenKind::Ident { .. } | TokenKind::Punct('{')
                )
            })
        {
            i += 1;
            let mut paths = Vec::new();
            parse_use_tree(tokens, &mut i, &[], &mut paths);
            if tokens.get(i).is_some_and(|t| t.is_punct(';')) {
                i += 1;
            }
            for path in &paths {
                check_use_path(display_file, &mod_stack, path, target, violations);
            }
            continue;
        }

        // `extern crate <name> [as <alias>]`
        if tokens[i].is_keyword("extern")
            && tokens.get(i + 1).is_some_and(|t| t.is_keyword("crate"))
            && let Some(crate_tok) = tokens.get(i + 2)
            && let Some(name) = crate_tok.ident_text()
        {
            if matches!(name, "std" | "core")
                || (name == "self" && !target.is_runtime_isolated_driver())
            {
                violations.push(format!(
                    "{display_file}:{}: forbidden `extern crate {name}` in {}",
                    crate_tok.line,
                    target.module_kind_label()
                ));
            } else if let Some(reason) = target.forbidden_crate_reason(name) {
                violations.push(format!("{display_file}:{}: {reason}", crate_tok.line));
            }
            i += 3;
            continue;
        }

        // Keyword `unsafe`
        if tokens[i].is_keyword("unsafe") {
            violations.push(format!(
                "{display_file}:{}: forbidden `unsafe` in {}",
                tokens[i].line,
                target.module_kind_label()
            ));
            i += 1;
            continue;
        }

        // In `allow_std_time_types` modules (`core/time.rs`), forbid ANY
        // `.elapsed()` call and ANY `::now` / `::elapsed` associated call
        // (covers `<Instant>::now()`, `Self::now()`, type aliases, etc.).
        if target.allow_std_time_types() {
            if tokens[i].is_punct('.')
                && tokens
                    .get(i + 1)
                    .is_some_and(|t| t.ident_text() == Some("elapsed"))
                && tokens.get(i + 2).is_some_and(|t| t.is_punct('('))
            {
                violations.push(format!(
                    "{display_file}:{}: forbidden ambient clock read `.elapsed()`",
                    tokens[i + 1].line
                ));
                i += 3;
                continue;
            }
            if tokens[i].kind == TokenKind::ColonColon
                && let Some(member_tok) = tokens.get(i + 1)
                && let Some(member) = member_tok.ident_text()
                && matches!(member, "now" | "elapsed")
            {
                violations.push(format!(
                    "{display_file}:{}: forbidden ambient clock call `::{member}`",
                    member_tok.line
                ));
                i += 2;
                continue;
            }
        }

        let Some(ident) = tokens[i].ident_text() else {
            i += 1;
            continue;
        };
        let line = tokens[i].line;

        // `include!(...)` macro invocation
        if ident == "include" && tokens.get(i + 1).is_some_and(|t| t.is_punct('!')) {
            violations.push(format!(
                "{display_file}:{line}: forbidden `include!` macro in {}",
                target.module_kind_label()
            ));
            i += 2;
            continue;
        }

        if target.is_runtime_isolated_driver() {
            check_crate_root_path_token(display_file, tokens, i, target, violations);
            i += 1;
            continue;
        }

        match ident {
            "Instant" => {
                if has_assoc_member(tokens, i, "now") {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden ambient monotonic clock `Instant::now`"
                    ));
                    i += 3;
                    continue;
                }
                if has_assoc_member(tokens, i, "elapsed") {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden ambient monotonic clock `Instant::elapsed`"
                    ));
                    i += 3;
                    continue;
                }
                if !target.allow_std_time_types() {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden platform clock type `std::time::Instant`"
                    ));
                }
            }
            "SystemTime" => {
                if has_assoc_member(tokens, i, "now") {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden ambient wall clock `SystemTime::now`"
                    ));
                    i += 3;
                    continue;
                }
                if has_assoc_member(tokens, i, "elapsed") {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden ambient wall clock `SystemTime::elapsed`"
                    ));
                    i += 3;
                    continue;
                }
                if !target.allow_std_time_types() {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden platform clock type `std::time::SystemTime`"
                    ));
                }
            }
            "RandomState" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden ambient entropy `RandomState`"
                ));
            }
            "TcpStream" | "TcpListener" | "UdpSocket" | "UnixStream" | "UnixListener"
            | "UnixDatagram" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden OS socket I/O `{ident}`"
                ));
            }
            "crate" if tokens[i].is_keyword("crate") => {
                if let Some(member) = assoc_member_ident(tokens, i)
                    && let Some(reason) = forbidden_crate_module_reason(member)
                {
                    violations.push(format!("{display_file}:{line}: {reason}"));
                    i += 3;
                    continue;
                }
            }
            "super" if tokens[i].is_keyword("super") => {
                if tokens
                    .get(i + 1)
                    .is_some_and(|t| t.kind == TokenKind::ColonColon)
                {
                    let (chain, super_prefix_end) = collect_super_path_chain(tokens, i);
                    let chain_refs: Vec<&str> = chain.iter().map(String::as_str).collect();
                    if let Some(resolved) = resolve_crate_path(&mod_stack, &chain_refs)
                        && let Some(first) = resolved.first()
                        && let Some(reason) = forbidden_crate_module_reason(first)
                    {
                        violations.push(format!("{display_file}:{line}: {reason} (via `super::`)"));
                    }
                    // Advance only past the leading `super::` segments so tail
                    // tokens (e.g. `Instant::now`) are still scanned.
                    i = super_prefix_end;
                    continue;
                }
            }
            "std" => {
                if let Some(member) = assoc_member_ident(tokens, i) {
                    match member {
                        "fs" => {
                            violations.push(format!(
                                "{display_file}:{line}: forbidden filesystem I/O `std::fs`"
                            ));
                            i += 3;
                            continue;
                        }
                        "process" => {
                            violations.push(format!(
                                "{display_file}:{line}: forbidden process I/O `std::process`"
                            ));
                            i += 3;
                            continue;
                        }
                        "env" => {
                            violations.push(format!(
                                "{display_file}:{line}: forbidden process environment I/O `std::env`"
                            ));
                            i += 3;
                            continue;
                        }
                        "thread" => {
                            violations.push(format!(
                                "{display_file}:{line}: forbidden OS threading `std::thread`"
                            ));
                            i += 3;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            "thread" => {
                if let Some(member) = assoc_member_ident(tokens, i)
                    && matches!(member, "sleep" | "spawn")
                {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden OS threading `thread::{member}`"
                    ));
                    i += 3;
                    continue;
                }
            }
            "io" => {
                if let Some(member) = assoc_member_ident(tokens, i)
                    && matches!(member, "stdin" | "stdout" | "stderr")
                {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden standard stream I/O `io::{member}`"
                    ));
                    i += 3;
                    continue;
                }
            }
            other
                if tokens
                    .get(i + 1)
                    .is_some_and(|t| t.kind == TokenKind::ColonColon) =>
            {
                if let Some(reason) = forbidden_crate_reason(other) {
                    violations.push(format!("{display_file}:{line}: {reason}"));
                }
            }
            _ => {}
        }

        i += 1;
    }
}

/// Returns `true` when `tokens[idx]` names a crate-internal `crate::runtime`
/// submodule (`runtime::tokio_rt` or `runtime::compio_rt`) whose segment name
/// would otherwise collide with the `tokio_*` / `compio_*` external crate rule.
fn is_crate_runtime_submod_path(tokens: &[Token], idx: usize, ident: &str) -> bool {
    matches!(ident, "tokio_rt" | "compio_rt")
        && idx >= 2
        && tokens[idx - 1].kind == TokenKind::ColonColon
        && tokens[idx - 2].ident_text() == Some("runtime")
}

fn check_crate_root_path_token(
    display_file: &str,
    tokens: &[Token],
    idx: usize,
    target: BoundaryTarget,
    violations: &mut Vec<String>,
) {
    let tok = &tokens[idx];
    if let Some(ident) = tok.ident_text()
        && !(target.is_runtime_isolated_driver()
            && is_crate_runtime_submod_path(tokens, idx, ident))
        && tokens
            .get(idx + 1)
            .is_some_and(|t| t.kind == TokenKind::ColonColon)
        && let Some(reason) = target.forbidden_crate_reason(ident)
    {
        violations.push(format!("{display_file}:{}: {reason}", tok.line));
    }
}

fn scan_attr_tokens(
    display_file: &str,
    inner: &[Token],
    target: BoundaryTarget,
    violations: &mut Vec<String>,
) {
    let module_kind = target.module_kind_label();
    for (idx, tok) in inner.iter().enumerate() {
        if tok.is_keyword("unsafe") {
            violations.push(format!(
                "{display_file}:{}: forbidden `unsafe` in {module_kind}",
                tok.line
            ));
            continue;
        }
        if tok.ident_text() == Some("include")
            && inner.get(idx + 1).is_some_and(|t| t.is_punct('!'))
        {
            violations.push(format!(
                "{display_file}:{}: forbidden `include!` macro in {module_kind}",
                tok.line
            ));
            continue;
        }
        check_crate_root_path_token(display_file, inner, idx, target, violations);
    }
}

fn attr_contains_path_override(inner: &[Token]) -> bool {
    if inner.len() >= 2 && inner[0].ident_text() == Some("path") && inner[1].is_punct('=') {
        return true;
    }
    if inner.len() >= 4 && inner[0].ident_text() == Some("cfg_attr") && inner[1].is_punct('(') {
        return inner
            .windows(2)
            .any(|w| w[0].ident_text() == Some("path") && w[1].is_punct('='));
    }
    false
}

fn check_external_mod(
    ctx: &ScanContext<'_>,
    mod_stack: &[String],
    mod_name: &str,
    line: usize,
    violations: &mut Vec<String>,
) {
    let as_rs = format!("{mod_name}.rs");
    if is_skipped_test_or_fuzz_dir(mod_name) || is_skipped_test_or_fuzz_file(&as_rs) {
        violations.push(format!(
            "{}:{line}: production `mod {mod_name};` references skipped test/fuzz module name",
            ctx.display_file
        ));
        return;
    }

    let mut mod_dir = ctx.src_root.to_path_buf();
    for seg in mod_stack {
        mod_dir.push(seg);
    }
    let file_candidate = mod_dir.join(&as_rs);
    let dir_candidate = mod_dir.join(mod_name).join("mod.rs");

    if !ctx.scanned_files.contains(&file_candidate) && !ctx.scanned_files.contains(&dir_candidate) {
        violations.push(format!(
            "{}:{line}: production `mod {mod_name};` resolves outside scanned {} files",
            ctx.display_file,
            ctx.target.registry_kind_label()
        ));
    }
}

fn collect_super_path_chain(tokens: &[Token], start: usize) -> (Vec<String>, usize) {
    let mut segments = Vec::new();
    let mut cursor = start;
    let mut super_prefix_end = start;

    while let Some(tok) = tokens.get(cursor) {
        let Some(seg) = tok.ident_text() else {
            break;
        };
        let is_leading_super = seg == "super" && segments.iter().all(|s| s == "super");
        segments.push(seg.to_owned());
        cursor += 1;
        if tokens
            .get(cursor)
            .is_some_and(|t| t.kind == TokenKind::ColonColon)
        {
            cursor += 1;
            if is_leading_super {
                super_prefix_end = cursor;
            }
            continue;
        }
        break;
    }

    if super_prefix_end == start {
        super_prefix_end = start + 1;
    }
    (segments, super_prefix_end)
}

fn resolve_crate_path(module_path: &[String], segments: &[&str]) -> Option<Vec<String>> {
    match segments.first().copied() {
        Some("crate") => Some(segments[1..].iter().map(|s| (*s).to_owned()).collect()),
        Some("super") => {
            let super_count = segments.iter().take_while(|&&s| s == "super").count();
            if super_count > module_path.len() {
                return None;
            }
            let mut resolved = module_path[..module_path.len() - super_count].to_vec();
            for &seg in &segments[super_count..] {
                if seg != "self" {
                    resolved.push(seg.to_owned());
                }
            }
            Some(resolved)
        }
        _ => None,
    }
}

fn assoc_member_ident(tokens: &[Token], idx: usize) -> Option<&str> {
    tokens
        .get(idx + 1)
        .filter(|t| t.kind == TokenKind::ColonColon)?;
    tokens.get(idx + 2).and_then(Token::ident_text)
}

fn has_assoc_member(tokens: &[Token], idx: usize, member: &str) -> bool {
    assoc_member_ident(tokens, idx) == Some(member)
}

fn parse_use_tree(tokens: &[Token], i: &mut usize, prefix: &[String], out: &mut Vec<UsePath>) {
    let mut current = prefix.to_vec();

    if prefix.is_empty()
        && tokens
            .get(*i)
            .is_some_and(|t| t.kind == TokenKind::ColonColon)
    {
        *i += 1;
    }

    while let Some(tok) = tokens.get(*i) {
        if tok.is_punct('{') {
            *i += 1;
            while *i < tokens.len() && !tokens[*i].is_punct('}') {
                let before = *i;
                parse_use_tree(tokens, i, &current, out);
                if tokens.get(*i).is_some_and(|t| t.is_punct(',')) {
                    *i += 1;
                } else if *i == before {
                    break;
                }
            }
            if tokens.get(*i).is_some_and(|t| t.is_punct('}')) {
                *i += 1;
            }
            return;
        }
        if tok.is_punct('*') {
            let line = tok.line;
            *i += 1;
            current.push("*".to_owned());
            out.push(UsePath {
                segments: current,
                aliased: false,
                alias: None,
                line,
            });
            return;
        }
        if let Some(seg) = tok.ident_text() {
            let line = tok.line;
            let seg = seg.to_owned();
            *i += 1;
            if !(seg == "self" && !current.is_empty()) {
                current.push(seg);
            }
            if tokens
                .get(*i)
                .is_some_and(|t| t.kind == TokenKind::ColonColon)
            {
                *i += 1;
                continue;
            }
            let mut aliased = false;
            let mut alias = None;
            if tokens.get(*i).is_some_and(|t| t.is_keyword("as")) {
                aliased = true;
                *i += 1;
                if let Some(alias_tok) = tokens.get(*i) {
                    alias = Some(alias_tok.ident_text().unwrap_or("_").to_owned());
                    *i += 1;
                } else {
                    alias = Some("_".to_owned());
                }
            }
            if !current.is_empty() {
                out.push(UsePath {
                    segments: current,
                    aliased,
                    alias,
                    line,
                });
            }
            return;
        }
        break;
    }
}

fn check_use_path(
    display_file: &str,
    module_path: &[String],
    path: &UsePath,
    target: BoundaryTarget,
    violations: &mut Vec<String>,
) {
    let segs: Vec<&str> = path.segments.iter().map(String::as_str).collect();
    let line = path.line;

    // Shared `include!` and std/core aliasing/glob guards enforced in both pure
    // Sans-IO and runtime-isolated driver modes so unscanned code cannot be
    // spliced into boundary-checked modules via prelude or aliased imports.
    if segs.last() == Some(&"include") {
        violations.push(format!(
            "{display_file}:{line}: forbidden `include!` import `{}`",
            segs.join("::")
        ));
        return;
    }
    if matches!(segs.as_slice(), ["core" | "std"]) && path.aliased {
        violations.push(format!(
            "{display_file}:{line}: forbidden aliased `{}` import",
            segs[0]
        ));
        return;
    }
    if matches!(segs.as_slice(), ["core" | "std", "*"]) {
        violations.push(format!(
            "{display_file}:{line}: forbidden glob import `{}::*`",
            segs[0]
        ));
        return;
    }

    if let Some(&first) = segs.first()
        && let Some(reason) = target.forbidden_crate_reason(first)
    {
        violations.push(format!("{display_file}:{line}: {reason}"));
        return;
    }

    if target.is_runtime_isolated_driver() {
        return;
    }

    // Forbid glob and aliased root imports from `crate` and `super`.
    if segs == ["crate", "*"] {
        violations.push(format!(
            "{display_file}:{line}: forbidden glob import `crate::*`"
        ));
        return;
    }
    if segs.len() >= 2
        && segs.last() == Some(&"*")
        && segs[..segs.len() - 1].iter().all(|&s| s == "super")
    {
        violations.push(format!(
            "{display_file}:{line}: forbidden glob import `{}::*`",
            segs[..segs.len() - 1].join("::")
        ));
        return;
    }
    if path.aliased && (segs == ["crate"] || segs.iter().all(|&s| s == "super")) {
        violations.push(format!(
            "{display_file}:{line}: forbidden aliased module-root import `{}`",
            segs.join("::")
        ));
        return;
    }

    // Resolve `crate::...` and `super::...` against this file's crate-relative
    // module path so relative imports cannot bypass `clock`/`entropy`/`runtime`.
    if let Some(resolved) = resolve_crate_path(module_path, &segs)
        && let Some(first) = resolved.first()
    {
        if first == "*" {
            violations.push(format!(
                "{display_file}:{line}: forbidden glob import of crate root"
            ));
            return;
        }
        if let Some(reason) = forbidden_crate_module_reason(first) {
            let suffix = if segs.first() == Some(&"super") {
                " (via `super::`)"
            } else {
                ""
            };
            violations.push(format!("{display_file}:{line}: {reason}{suffix}"));
            return;
        }
    }

    if segs.first() == Some(&"std") && segs.len() >= 2 {
        match segs[1] {
            "fs" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden filesystem I/O `std::fs`"
                ));
                return;
            }
            "process" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden process I/O `std::process`"
                ));
                return;
            }
            "env" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden process environment I/O `std::env`"
                ));
                return;
            }
            "thread" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden OS threading `std::thread`"
                ));
                return;
            }
            "io" => {
                if segs.get(2) == Some(&"*") {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden glob import `std::io::*`"
                    ));
                    return;
                }
                if let Some(&item) = segs.get(2)
                    && matches!(item, "stdin" | "stdout" | "stderr")
                {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden standard stream I/O `io::{item}`"
                    ));
                    return;
                }
            }
            "time" => {
                if segs.len() == 2 && path.aliased {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden aliased `std::time` import"
                    ));
                    return;
                }
                if segs.get(2) == Some(&"*") {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden glob import `std::time::*`"
                    ));
                    return;
                }
                if let Some(&item) = segs.get(2)
                    && matches!(item, "Instant" | "SystemTime")
                {
                    if !target.allow_std_time_types() {
                        violations.push(format!(
                            "{display_file}:{line}: forbidden platform clock import `std::time::{item}`"
                        ));
                    } else if path.aliased {
                        violations.push(format!(
                            "{display_file}:{line}: forbidden aliased platform clock import `std::time::{item}`"
                        ));
                    }
                    return;
                }
            }
            _ => {}
        }
    }

    for pair in segs.windows(2) {
        if pair[0] == "thread" && matches!(pair[1], "sleep" | "spawn" | "*") {
            violations.push(format!(
                "{display_file}:{line}: forbidden OS threading `thread::{}`",
                pair[1]
            ));
            return;
        }
        if pair[0] == "io" && matches!(pair[1], "stdin" | "stdout" | "stderr") {
            violations.push(format!(
                "{display_file}:{line}: forbidden standard stream I/O `io::{}`",
                pair[1]
            ));
            return;
        }
    }

    for &seg in &segs {
        match seg {
            "RandomState" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden ambient entropy `RandomState`"
                ));
                return;
            }
            "TcpStream" | "TcpListener" | "UdpSocket" | "UnixStream" | "UnixListener"
            | "UnixDatagram" => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden OS socket I/O `{seg}`"
                ));
                return;
            }
            "Instant" | "SystemTime" if !target.allow_std_time_types() => {
                violations.push(format!(
                    "{display_file}:{line}: forbidden platform clock import `std::time::{seg}`"
                ));
                return;
            }
            _ => {}
        }
    }
}

fn forbidden_crate_module_reason(module: &str) -> Option<&'static str> {
    match module {
        "clock" => Some("forbidden ambient clock module `crate::clock`"),
        "entropy" => Some("forbidden ambient entropy module `crate::entropy`"),
        "runtime" => Some("forbidden runtime module `crate::runtime`"),
        _ => None,
    }
}

fn forbidden_runtime_crate_reason(name: &str) -> Option<String> {
    match name {
        "tokio" => Some("forbidden async runtime `tokio`".to_owned()),
        other if other.starts_with("tokio_") => Some(format!("forbidden async runtime `{other}`")),
        "smol" => Some("forbidden async runtime `smol`".to_owned()),
        "compio" => Some("forbidden async runtime `compio`".to_owned()),
        other if other.starts_with("compio_") => Some(format!("forbidden async runtime `{other}`")),
        "async_io" => Some("forbidden async reactor `async_io`".to_owned()),
        "async_net" => Some("forbidden async networking `async_net`".to_owned()),
        "blocking" => Some("forbidden blocking threadpool crate `blocking`".to_owned()),
        _ => None,
    }
}

fn forbidden_crate_reason(name: &str) -> Option<String> {
    if let Some(reason) = forbidden_runtime_crate_reason(name) {
        return Some(reason);
    }
    match name {
        "getrandom" => Some("forbidden ambient entropy `getrandom`".to_owned()),
        "wasi" => Some("forbidden WASI I/O crate `wasi`".to_owned()),
        "socket2" => Some("forbidden OS socket crate `socket2`".to_owned()),
        "quinn_udp" => Some("forbidden OS UDP socket crate `quinn_udp`".to_owned()),
        "rustls_native_certs" => {
            Some("forbidden OS certificate store crate `rustls_native_certs`".to_owned())
        }
        "wasmtime" => Some("forbidden Wasmtime runtime crate `wasmtime`".to_owned()),
        other if other.starts_with("wasmtime_") => {
            Some(format!("forbidden Wasmtime runtime crate `{other}`"))
        }
        "libc" => Some("forbidden OS/FFI crate `libc`".to_owned()),
        "windows_sys" => Some("forbidden OS/FFI crate `windows_sys`".to_owned()),
        "system_configuration" => {
            Some("forbidden macOS system configuration crate `system_configuration`".to_owned())
        }
        "hyper" => Some("forbidden HTTP runtime crate `hyper`".to_owned()),
        other if other.starts_with("hyper_") => {
            Some(format!("forbidden HTTP runtime crate `{other}`"))
        }
        _ => None,
    }
}

// ── Crate-wide production `std::time::Instant` / `tokio::time::Instant` gate ─

fn check_instant_allowlist(
    root: &Path,
    allowlist: &[InstantAllowEntry],
) -> Result<InstantAuditSummary, String> {
    let src_root = root.join(AIODUCT_SRC_REL);
    let mut violations = Vec::new();

    let allow_map = validate_instant_allowlist(allowlist, &mut violations);
    let prod_files = discover_production_module_files(&src_root, &mut violations)?;

    for &rel_path in allow_map.keys() {
        if !prod_files.contains_key(rel_path) {
            violations.push(format!(
                "{AIODUCT_SRC_REL}/{rel_path}:1: allowlisted Instant-boundary file is not a reachable production module under `{AIODUCT_SRC_REL}/lib.rs`"
            ));
        }
    }

    let mut ambient_now_files = 0usize;
    let mut type_only_files = 0usize;

    for (rel_path, prod_tokens) in &prod_files {
        let display_file = format!("{AIODUCT_SRC_REL}/{rel_path}");
        let allow = allow_map.get(rel_path.as_str()).copied();
        let findings =
            scan_file_platform_instant(&display_file, prod_tokens, allow, &mut violations);
        if let Some(entry) = allow {
            if entry.allow_ambient_now {
                ambient_now_files += 1;
            } else {
                type_only_files += 1;
            }
            if !findings.saw_platform_instant {
                violations.push(format!(
                    "{display_file}:1: stale Instant allowlist entry (no production `std::time::Instant` or `tokio::time::Instant` reference found; remove it from `PRODUCTION_INSTANT_ALLOWLIST`)"
                ));
            } else if entry.allow_ambient_now && !findings.saw_ambient_now {
                violations.push(format!(
                    "{display_file}:1: over-broad Instant allowlist entry (`allow_ambient_now` is set, but no production ambient `::now`/`::elapsed` call was found; downgrade to `type_only`)"
                ));
            }
        }
    }

    if violations.is_empty() {
        Ok(InstantAuditSummary {
            production_files_checked: prod_files.len(),
            allowlisted_files: allow_map.len(),
            ambient_now_files,
            type_only_files,
        })
    } else {
        violations.sort();
        violations.dedup();
        Err(format!(
            "Production `Instant` allowlist check failed with {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ))
    }
}

fn validate_instant_allowlist(
    allowlist: &[InstantAllowEntry],
    violations: &mut Vec<String>,
) -> BTreeMap<&'static str, InstantAllowEntry> {
    let mut map = BTreeMap::new();
    let mut prev: Option<&str> = None;

    for &entry in allowlist {
        let rel = entry.rel_path;
        if rel.is_empty()
            || !rel.ends_with(".rs")
            || Path::new(rel)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            violations.push(format!(
                "{AIODUCT_SRC_REL}/{rel}:1: invalid Instant allowlist path"
            ));
            continue;
        }
        if let Some(prev_rel) = prev {
            if rel == prev_rel {
                violations.push(format!(
                    "{AIODUCT_SRC_REL}/{rel}:1: duplicate Instant allowlist entry"
                ));
                continue;
            }
            if rel < prev_rel {
                violations.push(format!(
                    "{AIODUCT_SRC_REL}/{rel}:1: `PRODUCTION_INSTANT_ALLOWLIST` must be sorted ascending (comes after `{prev_rel}`)"
                ));
            }
        }
        prev = Some(rel);
        if map.insert(rel, entry).is_some() {
            violations.push(format!(
                "{AIODUCT_SRC_REL}/{rel}:1: duplicate Instant allowlist entry"
            ));
        }
    }

    map
}

fn discover_production_module_files(
    src_root: &Path,
    violations: &mut Vec<String>,
) -> Result<BTreeMap<String, Vec<Token>>, String> {
    let lib_rs = src_root.join("lib.rs");
    if !lib_rs.is_file() {
        violations.push(format!(
            "{AIODUCT_SRC_REL}/lib.rs:1: missing crate root `lib.rs`"
        ));
        return Ok(BTreeMap::new());
    }

    let mut discovered: BTreeMap<String, Vec<Token>> = BTreeMap::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    let mut worklist: VecDeque<(PathBuf, String)> = VecDeque::new();

    queued.insert("lib.rs".to_owned());
    worklist.push_back((lib_rs, "lib.rs".to_owned()));

    while let Some((file_path, rel_path)) = worklist.pop_front() {
        let content = fs::read_to_string(&file_path)
            .map_err(|err| format!("failed to read `{}`: {err}", file_path.display()))?;
        let display_file = format!("{AIODUCT_SRC_REL}/{rel_path}");
        let tokens = tokenize_rust(&content);
        let prod_tokens = filter_production_tokens(&tokens);

        let mut mod_stack = file_module_path(src_root, &file_path);
        let mut brace_pushed_mod: Vec<bool> = Vec::new();
        let mut pending_inline_mod: Option<String> = None;
        let len = prod_tokens.len();
        let mut i = 0usize;

        while i < len {
            if prod_tokens[i].is_punct('{') {
                if let Some(name) = pending_inline_mod.take() {
                    mod_stack.push(name);
                    brace_pushed_mod.push(true);
                } else {
                    brace_pushed_mod.push(false);
                }
                i += 1;
                continue;
            }
            if prod_tokens[i].is_punct('}') {
                if brace_pushed_mod.pop() == Some(true) {
                    mod_stack.pop();
                }
                i += 1;
                continue;
            }

            if prod_tokens[i].is_punct('#') && i + 1 < len && prod_tokens[i + 1].is_punct('[') {
                let attr_end = skip_balanced(&prod_tokens, i + 1, len, '[', ']');
                if attr_end > i + 2 && prod_tokens[attr_end - 1].is_punct(']') {
                    if attr_contains_path_override(&prod_tokens[i + 2..attr_end - 1]) {
                        violations.push(format!(
                            "{display_file}:{}: forbidden `#[path]` attribute in production module",
                            prod_tokens[i].line
                        ));
                    }
                    i = attr_end;
                    continue;
                }
                i += 1;
                continue;
            }
            if prod_tokens[i].is_punct('#')
                && i + 2 < len
                && prod_tokens[i + 1].is_punct('!')
                && prod_tokens[i + 2].is_punct('[')
            {
                let attr_end = skip_balanced(&prod_tokens, i + 2, len, '[', ']');
                i = attr_end.max(i + 1);
                continue;
            }

            // Skip `macro_rules! name { ... }` / `(...)` / `[...]` bodies so
            // template tokens never register fake external modules.
            if prod_tokens[i].is_keyword("macro_rules")
                && prod_tokens.get(i + 1).is_some_and(|t| t.is_punct('!'))
                && prod_tokens.get(i + 2).and_then(Token::ident_text).is_some()
                && let Some(delim) = prod_tokens.get(i + 3)
            {
                if delim.is_punct('{') {
                    i = skip_balanced(&prod_tokens, i + 3, len, '{', '}');
                    continue;
                }
                if delim.is_punct('(') {
                    i = skip_balanced(&prod_tokens, i + 3, len, '(', ')');
                    continue;
                }
                if delim.is_punct('[') {
                    i = skip_balanced(&prod_tokens, i + 3, len, '[', ']');
                    continue;
                }
            }

            if prod_tokens[i].is_punct('(') {
                i = skip_balanced(&prod_tokens, i, len, '(', ')');
                continue;
            }
            if prod_tokens[i].is_punct('[') {
                i = skip_balanced(&prod_tokens, i, len, '[', ']');
                continue;
            }

            if prod_tokens[i].ident_text() == Some("include")
                && prod_tokens.get(i + 1).is_some_and(|t| t.is_punct('!'))
            {
                violations.push(format!(
                    "{display_file}:{}: forbidden `include!` macro in production module",
                    prod_tokens[i].line
                ));
                i += 2;
                continue;
            }

            if prod_tokens[i].is_keyword("mod")
                && let Some(name_tok) = prod_tokens.get(i + 1)
                && let Some(mod_name) = name_tok.ident_text()
            {
                if prod_tokens.get(i + 2).is_some_and(|t| t.is_punct(';')) {
                    let mut mod_dir = src_root.to_path_buf();
                    for seg in &mod_stack {
                        mod_dir.push(seg);
                    }
                    let file_candidate = mod_dir.join(format!("{mod_name}.rs"));
                    let dir_candidate = mod_dir.join(mod_name).join("mod.rs");
                    let resolved = if file_candidate.is_file() {
                        Some(file_candidate)
                    } else if dir_candidate.is_file() {
                        Some(dir_candidate)
                    } else {
                        None
                    };
                    if let Some(child_path) = resolved {
                        let child_rel = child_path
                            .strip_prefix(src_root)
                            .unwrap_or(&child_path)
                            .to_string_lossy()
                            .replace('\\', "/");
                        if queued.insert(child_rel.clone()) {
                            worklist.push_back((child_path, child_rel));
                        }
                    } else {
                        violations.push(format!(
                            "{display_file}:{}: production `mod {mod_name};` target file not found",
                            name_tok.line
                        ));
                    }
                    i += 3;
                    continue;
                }
                if prod_tokens.get(i + 2).is_some_and(|t| t.is_punct('{')) {
                    pending_inline_mod = Some(mod_name.to_owned());
                    i += 2;
                    continue;
                }
            }

            i += 1;
        }

        discovered.insert(rel_path, prod_tokens);
    }

    Ok(discovered)
}

#[derive(Default)]
struct InstantFileFindings {
    saw_platform_instant: bool,
    saw_ambient_now: bool,
}

fn scan_file_platform_instant(
    display_file: &str,
    tokens: &[Token],
    allow: Option<InstantAllowEntry>,
    violations: &mut Vec<String>,
) -> InstantFileFindings {
    let mut findings = InstantFileFindings::default();
    let mut crate_aliases: BTreeSet<String> =
        ["std".to_owned(), "tokio".to_owned()].into_iter().collect();
    let mut time_mod_aliases: BTreeSet<String> = BTreeSet::new();
    let mut instant_aliases: BTreeSet<String> = BTreeSet::new();

    // Pass 1: collect all `extern crate` and `use` statements (and local
    // `type Alias = ...Instant;`) until fixpoint so import ordering inside a
    // file can never evade detection.
    let mut all_use_paths: Vec<UsePath> = Vec::new();
    let len = tokens.len();
    let mut i = 0usize;
    while i < len {
        if let Some(next_i) = skip_attr_if_present(tokens, i) {
            i = next_i;
            continue;
        }

        if tokens[i].is_keyword("extern")
            && tokens.get(i + 1).is_some_and(|t| t.is_keyword("crate"))
            && let Some(crate_tok) = tokens.get(i + 2)
            && let Some(name) = crate_tok.ident_text()
        {
            if matches!(name, "std" | "tokio") {
                if tokens.get(i + 3).is_some_and(|t| t.is_keyword("as"))
                    && let Some(alias_tok) = tokens.get(i + 4)
                    && let Some(alias) = alias_tok.ident_text()
                    && alias != "_"
                {
                    crate_aliases.insert(alias.to_owned());
                    i += 5;
                    continue;
                }
                crate_aliases.insert(name.to_owned());
            }
            i += 3;
            continue;
        }

        if tokens[i].is_keyword("use")
            && tokens.get(i + 1).is_some_and(|next| {
                matches!(
                    next.kind,
                    TokenKind::ColonColon | TokenKind::Ident { .. } | TokenKind::Punct('{')
                )
            })
        {
            i += 1;
            parse_use_tree(tokens, &mut i, &[], &mut all_use_paths);
            if tokens.get(i).is_some_and(|t| t.is_punct(';')) {
                i += 1;
            }
            continue;
        }

        i += 1;
    }

    // Resolve chained `use` bindings to fixpoint (`use std as s; use s::time as t; use t::Instant as I;`).
    loop {
        let mut changed = false;
        for path in &all_use_paths {
            let segs: Vec<&str> = path.segments.iter().map(String::as_str).collect();
            if segs.is_empty() {
                continue;
            }
            if crate_aliases.contains(segs[0]) {
                match segs.as_slice() {
                    [_krate] => {
                        if let Some(bound) = path.bound_name() {
                            changed |= crate_aliases.insert(bound.to_owned());
                        }
                    }
                    [_krate, "time"] => {
                        if let Some(bound) = path.bound_name() {
                            changed |= time_mod_aliases.insert(bound.to_owned());
                        }
                    }
                    [_krate, "time", "Instant"] => {
                        findings.saw_platform_instant = true;
                        if let Some(bound) = path.bound_name() {
                            changed |= instant_aliases.insert(bound.to_owned());
                        }
                    }
                    _ => {}
                }
            } else if time_mod_aliases.contains(segs[0]) {
                match segs.as_slice() {
                    [_t] => {
                        if let Some(bound) = path.bound_name() {
                            changed |= time_mod_aliases.insert(bound.to_owned());
                        }
                    }
                    [_t, "Instant"] => {
                        findings.saw_platform_instant = true;
                        if let Some(bound) = path.bound_name() {
                            changed |= instant_aliases.insert(bound.to_owned());
                        }
                    }
                    _ => {}
                }
            } else if instant_aliases.contains(segs[0]) && segs.len() == 1 {
                findings.saw_platform_instant = true;
                if let Some(bound) = path.bound_name() {
                    changed |= instant_aliases.insert(bound.to_owned());
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Validate all collected `use` paths once bindings are resolved.
    for path in &all_use_paths {
        let segs: Vec<&str> = path.segments.iter().map(String::as_str).collect();
        let line = path.line;
        if segs.is_empty() {
            continue;
        }
        if crate_aliases.contains(segs[0]) {
            match segs.as_slice() {
                [krate, "*"] => {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden glob import `{krate}::*` in production module"
                    ));
                }
                [krate, "time", "*"] => {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden glob import `{krate}::time::*` in production module"
                    ));
                }
                [krate, "time", "Instant"] => {
                    findings.saw_platform_instant = true;
                    if allow.is_none() {
                        violations.push(format!(
                            "{display_file}:{line}: forbidden platform clock import `{krate}::time::Instant` outside `PRODUCTION_INSTANT_ALLOWLIST` (use `MonoTime`, `MonoClock`, or `RuntimeCompletion::now()`)"
                        ));
                    }
                }
                _ => {}
            }
        } else if time_mod_aliases.contains(segs[0]) {
            match segs.as_slice() {
                [t, "*"] => {
                    violations.push(format!(
                        "{display_file}:{line}: forbidden glob import `{t}::*` in production module"
                    ));
                }
                [t, "Instant"] => {
                    findings.saw_platform_instant = true;
                    if allow.is_none() {
                        violations.push(format!(
                            "{display_file}:{line}: forbidden platform clock import `{t}::Instant` outside `PRODUCTION_INSTANT_ALLOWLIST` (use `MonoTime`, `MonoClock`, or `RuntimeCompletion::now()`)"
                        ));
                    }
                }
                _ => {}
            }
        }
    }

    // Collect local `type <Name> = [::]<platform_instant>;` aliases to fixpoint.
    loop {
        let mut changed = false;
        let mut idx = 0usize;
        while idx < len {
            if let Some(next_idx) = skip_attr_if_present(tokens, idx) {
                idx = next_idx;
                continue;
            }
            if tokens[idx].is_keyword("type")
                && let Some(alias_tok) = tokens.get(idx + 1)
                && let Some(alias_name) = alias_tok.ident_text()
                && tokens.get(idx + 2).is_some_and(|t| t.is_punct('='))
            {
                let mut rhs = idx + 3;
                if tokens
                    .get(rhs)
                    .is_some_and(|t| t.kind == TokenKind::ColonColon)
                {
                    rhs += 1;
                }
                if let Some(end_idx) = match_platform_instant_path(
                    tokens,
                    rhs,
                    &crate_aliases,
                    &time_mod_aliases,
                    &instant_aliases,
                ) && tokens.get(end_idx + 1).is_some_and(|t| t.is_punct(';'))
                {
                    findings.saw_platform_instant = true;
                    changed |= instant_aliases.insert(alias_name.to_owned());
                }
            }
            idx += 1;
        }
        if !changed {
            break;
        }
    }

    // Pass 2: scan all non-attribute, non-`use` tokens for qualified paths,
    // imported aliases, ambient `::now` / `::elapsed`, and `.elapsed()`.
    let mut i = 0usize;
    while i < len {
        if let Some(next_i) = skip_attr_if_present(tokens, i) {
            i = next_i;
            continue;
        }

        // Skip `use ...;` statements already checked in Pass 1.
        if tokens[i].is_keyword("use")
            && tokens.get(i + 1).is_some_and(|next| {
                matches!(
                    next.kind,
                    TokenKind::ColonColon | TokenKind::Ident { .. } | TokenKind::Punct('{')
                )
            })
        {
            i += 1;
            let mut scratch = Vec::new();
            parse_use_tree(tokens, &mut i, &[], &mut scratch);
            if tokens.get(i).is_some_and(|t| t.is_punct(';')) {
                i += 1;
            }
            continue;
        }

        // In type-only allowlisted files that import a platform `Instant` type,
        // forbid `.elapsed()` method calls so ambient clock reads cannot sneak
        // in via `instant.elapsed()`.
        if allow.is_some_and(|entry| !entry.allow_ambient_now)
            && !instant_aliases.is_empty()
            && tokens[i].is_punct('.')
            && tokens
                .get(i + 1)
                .is_some_and(|t| t.ident_text() == Some("elapsed"))
            && tokens.get(i + 2).is_some_and(|t| t.is_punct('('))
        {
            violations.push(format!(
                "{display_file}:{}: forbidden ambient clock read `.elapsed()` in type-only Instant boundary file",
                tokens[i + 1].line
            ));
            i += 3;
            continue;
        }

        let prev_is_member_access = i > 0
            && (tokens[i - 1].is_punct('.')
                || (tokens[i - 1].kind == TokenKind::ColonColon
                    && i >= 2
                    && tokens[i - 2].ident_text().is_some()));

        if !prev_is_member_access
            && let Some(end_idx) = match_platform_instant_path(
                tokens,
                i,
                &crate_aliases,
                &time_mod_aliases,
                &instant_aliases,
            )
        {
            let line = tokens[i].line;
            findings.saw_platform_instant = true;

            if let Some((member, after_idx)) = following_assoc_clock_call(tokens, end_idx) {
                findings.saw_ambient_now = true;
                match allow {
                    Some(entry) if entry.allow_ambient_now => {}
                    Some(_) => {
                        violations.push(format!(
                            "{display_file}:{line}: forbidden ambient platform clock `Instant::{member}` in type-only Instant boundary file"
                        ));
                    }
                    None => {
                        violations.push(format!(
                            "{display_file}:{line}: forbidden ambient platform clock `Instant::{member}` outside `PRODUCTION_INSTANT_ALLOWLIST` (use `MonoTime`, `MonoClock`, or `RuntimeCompletion::now()`)"
                        ));
                    }
                }
                i = after_idx;
                continue;
            }

            if allow.is_none() {
                violations.push(format!(
                    "{display_file}:{line}: forbidden platform clock type `std::time::Instant` / `tokio::time::Instant` outside `PRODUCTION_INSTANT_ALLOWLIST` (use `MonoTime` or `MonoClock`)"
                ));
            }
            i = end_idx + 1;
            continue;
        }

        i += 1;
    }

    findings
}

fn skip_attr_if_present(tokens: &[Token], i: usize) -> Option<usize> {
    let len = tokens.len();
    if tokens[i].is_punct('#') && i + 1 < len && tokens[i + 1].is_punct('[') {
        let attr_end = skip_balanced(tokens, i + 1, len, '[', ']');
        return Some(attr_end.max(i + 1));
    }
    if tokens[i].is_punct('#')
        && i + 2 < len
        && tokens[i + 1].is_punct('!')
        && tokens[i + 2].is_punct('[')
    {
        let attr_end = skip_balanced(tokens, i + 2, len, '[', ']');
        return Some(attr_end.max(i + 1));
    }
    None
}

/// Match `<crate_alias>::time::Instant`, `<time_mod_alias>::Instant`, or a
/// bare imported `<instant_alias>` starting at `start`, returning the inclusive
/// index of the final identifier token.
fn match_platform_instant_path(
    tokens: &[Token],
    start: usize,
    crate_aliases: &BTreeSet<String>,
    time_mod_aliases: &BTreeSet<String>,
    instant_aliases: &BTreeSet<String>,
) -> Option<usize> {
    let first = tokens.get(start)?.ident_text()?;

    if crate_aliases.contains(first)
        && tokens
            .get(start + 1)
            .is_some_and(|t| t.kind == TokenKind::ColonColon)
        && tokens.get(start + 2).and_then(Token::ident_text) == Some("time")
        && tokens
            .get(start + 3)
            .is_some_and(|t| t.kind == TokenKind::ColonColon)
        && tokens.get(start + 4).and_then(Token::ident_text) == Some("Instant")
    {
        return Some(start + 4);
    }

    if time_mod_aliases.contains(first)
        && tokens
            .get(start + 1)
            .is_some_and(|t| t.kind == TokenKind::ColonColon)
        && tokens.get(start + 2).and_then(Token::ident_text) == Some("Instant")
    {
        return Some(start + 2);
    }

    if instant_aliases.contains(first) {
        return Some(start);
    }

    None
}

/// Check whether `tokens[end_idx]` is immediately followed by `::now` or
/// `::elapsed` (or `>::now` / `>::elapsed` for angle-bracketed `<Instant>::now`).
fn following_assoc_clock_call(tokens: &[Token], end_idx: usize) -> Option<(&'static str, usize)> {
    let mut cursor = end_idx + 1;
    if tokens.get(cursor).is_some_and(|t| t.is_punct('>')) {
        cursor += 1;
    }
    if !tokens
        .get(cursor)
        .is_some_and(|t| t.kind == TokenKind::ColonColon)
    {
        return None;
    }
    let member = tokens.get(cursor + 1)?.ident_text()?;
    match member {
        "now" => Some(("now", cursor + 2)),
        "elapsed" => Some(("elapsed", cursor + 2)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn temp_repo_root(label: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aioduct-xtask-sans-io-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(AIODUCT_SRC_REL)).unwrap();
        dir
    }

    fn write_src(root: &Path, rel: &str, content: &str) {
        let path = root.join(AIODUCT_SRC_REL).join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn real_repository_passes_sans_io_boundaries() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under the workspace root");
        let (pure_summary, driver_summary) =
            check_all_repo_boundaries(repo_root, PURE_SANS_IO_TARGETS, RUNTIME_ISOLATED_TARGETS)
                .expect("registered boundary-checked modules in repository must pass check");
        assert_eq!(pure_summary.targets_checked, PURE_SANS_IO_TARGETS.len());
        assert!(pure_summary.files_checked >= PURE_SANS_IO_TARGETS.len());
        assert_eq!(
            driver_summary.targets_checked,
            RUNTIME_ISOLATED_TARGETS.len()
        );
        assert!(driver_summary.files_checked >= RUNTIME_ISOLATED_TARGETS.len());
    }

    #[test]
    fn runtime_isolated_driver_catches_direct_runtime_crates_and_allows_crate_runtime() {
        let root = temp_repo_root("runtime-isolated-driver");
        write_src(
            &root,
            "driver_ok/mod.rs",
            "\
#![forbid(unsafe_code)]
use std::sync::Arc;
use std::time::Instant;
use crate::runtime::tokio_rt::{TokioRuntimeId, TokioRuntimeScope};
use crate::runtime::compio_rt::CompioRuntimeScope;
use crate::runtime::{RuntimePoll, SmolRuntime};

#[cfg(feature = \"tokio\")]
pub fn ok() {
    let _ = crate::runtime::tokio_rt::TokioRuntimeScope::try_current();
    let _ = crate::runtime::compio_rt::CompioRuntimeScope::try_current();
    let _ = Instant::now();
}

#[cfg(test)]
mod tests {
    fn test_only() {
        let _ = tokio::runtime::Handle::try_current();
        let _ = smol::spawn(async {});
    }
}

#[cfg(feature = \"__fuzz\")]
mod fuzz_only {
    fn fuzz() {
        let _ = tokio::runtime::Handle::try_current();
    }
}
",
        );
        let ok_summary =
            check_repo_boundaries(&root, &[BoundaryTarget::runtime_isolated("driver_ok")])
                .expect("crate::runtime hooks and test/fuzz runtimes must pass");
        assert_eq!(ok_summary.files_checked, 1);

        write_src(
            &root,
            "driver_bad/mod.rs",
            "\
#![path = \"..\"]
#![cfg_attr(all(), path = \"..\")]
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;
use std::include as inc;
use core::include as inc2;
use std::prelude::v1::include as inc3;
use core::prelude::rust_2024::include as inc4;
use std as s;
use core as c;
use std::*;
use core::*;
extern crate smol;
extern crate std as s_ext;
extern crate core as c_ext;

#[path = \"../transport.rs\"]
mod sneaky_path;

#[r#path = \"../transport.rs\"]
mod sneaky_raw_path;

#[r#cfg_attr(all(), path = \"../transport.rs\")]
mod sneaky_raw_cfg_attr;

#[cfg_attr(all(), r#path = \"../transport.rs\")]
mod sneaky_cfg_raw_path;

mod unscanned_child;

#[doc = include!(\"../transport.rs\")]
pub fn doc_include() {}

#[tokio::main]
async fn main_attr() {}

#[cfg_attr(all(), compio::main)]
async fn cfg_attr_main() {}

#[unsafe(no_mangle)]
pub extern \"C\" fn bad_attr() {}

pub fn bad_return() -> ::tokio::runtime::Handle {
    return ::tokio::runtime::Handle::current();
}

pub fn bad_exprs(flag: bool, x: usize) {
    #[cfg(feature = \"tokio\")]
    ::tokio::spawn(async {});
    match flag {
        true => ::compio_runtime::spawn(async {}),
        false => ::smol::spawn(async {}),
    };
    if x > ::tokio::time::Duration::ZERO.as_secs() as usize {}
    let _ = compio_net::TcpStream::connect;
    let _ = async_io::Timer::never;
    let _ = async_net::TcpStream::connect;
    let _ = blocking::unblock(|| {});
    let _ = include!(\"../transport.rs\");
    unsafe {}
}
",
        );
        let err = check_repo_boundaries(&root, &[BoundaryTarget::runtime_isolated("driver_bad")])
            .unwrap_err();
        for expected in [
            "driver_bad/mod.rs:1: missing leading root `#![forbid(unsafe_code)]` attribute",
            "driver_bad/mod.rs:1: forbidden `#![path]` attribute in runtime-isolated driver module",
            "driver_bad/mod.rs:2: forbidden `#![path]` attribute in runtime-isolated driver module",
            "driver_bad/mod.rs:3: forbidden async runtime `tokio`",
            "driver_bad/mod.rs:4: forbidden async runtime `tokio_util`",
            "driver_bad/mod.rs:5: forbidden `include!` import `std::include`",
            "driver_bad/mod.rs:6: forbidden `include!` import `core::include`",
            "driver_bad/mod.rs:7: forbidden `include!` import `std::prelude::v1::include`",
            "driver_bad/mod.rs:8: forbidden `include!` import `core::prelude::rust_2024::include`",
            "driver_bad/mod.rs:9: forbidden aliased `std` import",
            "driver_bad/mod.rs:10: forbidden aliased `core` import",
            "driver_bad/mod.rs:11: forbidden glob import `std::*`",
            "driver_bad/mod.rs:12: forbidden glob import `core::*`",
            "driver_bad/mod.rs:13: forbidden async runtime `smol`",
            "driver_bad/mod.rs:14: forbidden `extern crate std` in runtime-isolated driver module",
            "driver_bad/mod.rs:15: forbidden `extern crate core` in runtime-isolated driver module",
            "driver_bad/mod.rs:17: forbidden `#[path]` attribute in runtime-isolated driver module",
            "driver_bad/mod.rs:20: forbidden `#[path]` attribute in runtime-isolated driver module",
            "driver_bad/mod.rs:23: forbidden `#[path]` attribute in runtime-isolated driver module",
            "driver_bad/mod.rs:26: forbidden `#[path]` attribute in runtime-isolated driver module",
            "driver_bad/mod.rs:29: production `mod unscanned_child;` resolves outside scanned runtime-isolated driver files",
            "driver_bad/mod.rs:31: forbidden `include!` macro in runtime-isolated driver module",
            "driver_bad/mod.rs:34: forbidden async runtime `tokio`",
            "driver_bad/mod.rs:37: forbidden async runtime `compio`",
            "driver_bad/mod.rs:40: forbidden `unsafe` in runtime-isolated driver module",
            "driver_bad/mod.rs:43: forbidden async runtime `tokio`",
            "driver_bad/mod.rs:44: forbidden async runtime `tokio`",
            "driver_bad/mod.rs:49: forbidden async runtime `tokio`",
            "driver_bad/mod.rs:51: forbidden async runtime `compio_runtime`",
            "driver_bad/mod.rs:52: forbidden async runtime `smol`",
            "driver_bad/mod.rs:54: forbidden async runtime `tokio`",
            "driver_bad/mod.rs:55: forbidden async runtime `compio_net`",
            "driver_bad/mod.rs:56: forbidden async reactor `async_io`",
            "driver_bad/mod.rs:57: forbidden async networking `async_net`",
            "driver_bad/mod.rs:58: forbidden blocking threadpool crate `blocking`",
            "driver_bad/mod.rs:59: forbidden `include!` macro in runtime-isolated driver module",
            "driver_bad/mod.rs:60: forbidden `unsafe` in runtime-isolated driver module",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        // Cross-registry duplicates, isolated cross-registry directory-child
        // overlaps, and non-short-circuiting violation reporting across pure
        // and driver target groups.
        write_src(
            &root,
            "driver_ok/sub.rs",
            "#![forbid(unsafe_code)]\npub fn sub() {}\n",
        );
        let dup_err = check_all_repo_boundaries(
            &root,
            &[BoundaryTarget::strict("driver_ok")],
            &[BoundaryTarget::runtime_isolated("driver_ok")],
        )
        .unwrap_err();
        assert!(
            dup_err.contains("duplicate registered boundary target"),
            "{dup_err}"
        );
        let cross_overlap_err = check_all_repo_boundaries(
            &root,
            &[BoundaryTarget::strict("driver_ok/sub.rs")],
            &[BoundaryTarget::runtime_isolated("driver_ok")],
        )
        .unwrap_err();
        assert!(
            cross_overlap_err.contains("overlaps directory target `driver_ok`"),
            "{cross_overlap_err}"
        );

        // Adversarial `try_skip_type_generics` and macro-token-prefix bypasses:
        // comparison/shift expressions (`a > -1`, `a >> 1`, `a >>= 1`),
        // parenthesized calls `(tokio::spawn)(...)`, `if a < b {}`, and
        // `macro!(tag ::tokio::...)` must not swallow or hide production code.
        write_src(
            &root,
            "driver_generics_bypass/mod.rs",
            "\
#![forbid(unsafe_code)]

macro_rules! sneak {
    ($tag:ident $e:expr) => { $e };
}

pub fn bypass_tuple(mut a: i32, b: i32) {
    let _ = (
        #[cfg(test)]
        a < b,
        {
            let _ = tokio::runtime::Handle::try_current();
        },
        a > -1,
    );
    let _ = (
        #[cfg(test)]
        a < b,
        (smol::spawn(async {})),
        a > ::core::primitive::i32::MIN,
    );
    let _ = (
        #[cfg(test)]
        a < b,
        tokio::runtime::Handle::try_current,
        a >> 1,
    );
    let _ = (
        #[cfg(test)]
        a < b,
        (blocking::unblock)(|| {}),
        a >>= 1,
    );
    #[cfg(test)]
    if a < b {}
    {
        let _ = compio_runtime::spawn(async {});
    }
    let _ = a > !0;
    sneak!(tag ::async_io::Timer::never());
}
",
        );
        let generics_err = check_repo_boundaries(
            &root,
            &[BoundaryTarget::runtime_isolated("driver_generics_bypass")],
        )
        .unwrap_err();
        for expected in [
            "driver_generics_bypass/mod.rs:12: forbidden async runtime `tokio`",
            "driver_generics_bypass/mod.rs:19: forbidden async runtime `smol`",
            "driver_generics_bypass/mod.rs:25: forbidden async runtime `tokio`",
            "driver_generics_bypass/mod.rs:31: forbidden blocking threadpool crate `blocking`",
            "driver_generics_bypass/mod.rs:37: forbidden async runtime `compio_runtime`",
            "driver_generics_bypass/mod.rs:40: forbidden async reactor `async_io`",
        ] {
            assert!(
                generics_err.contains(expected),
                "missing `{expected}` in:\n{generics_err}"
            );
        }

        write_src(
            &root,
            "pure_bad.rs",
            "#![forbid(unsafe_code)]\nextern crate self as k;\nfn f() { let _ = std::time::Instant::now(); }\n",
        );
        let both_err = check_all_repo_boundaries(
            &root,
            &[BoundaryTarget::strict("pure_bad.rs")],
            &[BoundaryTarget::runtime_isolated("driver_bad")],
        )
        .unwrap_err();
        assert!(
            both_err
                .contains("pure_bad.rs:2: forbidden `extern crate self` in pure Sans-IO module"),
            "{both_err}"
        );
        assert!(
            both_err.contains("pure_bad.rs:3: forbidden ambient monotonic clock `Instant::now`"),
            "{both_err}"
        );
        assert!(
            both_err.contains("driver_bad/mod.rs:3: forbidden async runtime `tokio`"),
            "{both_err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_missing_forbid_unsafe_code_and_rejects_macro_or_nested_forbid() {
        let root = temp_repo_root("missing-forbid");
        write_src(
            &root,
            "commented.rs",
            "// #![forbid(unsafe_code)]\npub fn ok() -> usize { 1 }\n",
        );
        write_src(
            &root,
            "nested/mod.rs",
            "mod child { #![forbid(unsafe_code)] }\npub fn ok() -> usize { 1 }\n",
        );
        write_src(
            &root,
            "macro_spoof.rs",
            "const FAKE: &str = stringify!(#![forbid(unsafe_code)]);\npub fn ok() -> usize { 1 }\n",
        );
        write_src(
            &root,
            "scoped_lint.rs",
            "#![forbid(foo::unsafe_code)]\npub fn ok() -> usize { 1 }\n",
        );

        let targets = [
            BoundaryTarget::strict("commented.rs"),
            BoundaryTarget::strict("nested"),
            BoundaryTarget::strict("macro_spoof.rs"),
            BoundaryTarget::strict("scoped_lint.rs"),
        ];
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        for rel in [
            "commented.rs",
            "nested/mod.rs",
            "macro_spoof.rs",
            "scoped_lint.rs",
        ] {
            assert!(
                err.contains(&format!(
                    "crates/aioduct/src/{rel}:1: missing leading root `#![forbid(unsafe_code)]` attribute"
                )),
                "missing error for `{rel}` in:\n{err}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn accepts_multi_lint_and_trailing_comma_root_forbid_unsafe_code() {
        let root = temp_repo_root("multi-lint-forbid");
        write_src(
            &root,
            "multi.rs",
            "#![allow(dead_code)]\n#![forbid(missing_docs, clippy::unwrap_used, unsafe_code,)]\npub fn ok() -> usize { 1 }\n",
        );
        write_src(
            &root,
            "trailing.rs",
            "#![forbid(unsafe_code,)]\npub fn ok() -> usize { 1 }\n",
        );

        let targets = [
            BoundaryTarget::strict("multi.rs"),
            BoundaryTarget::strict("trailing.rs"),
        ];
        let summary = check_repo_boundaries(&root, &targets).unwrap();
        assert_eq!(summary.targets_checked, 2);
        assert_eq!(summary.files_checked, 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn macro_argument_inner_cfg_test_cannot_silence_following_production_code() {
        let root = temp_repo_root("macro-inner-cfg");
        write_src(
            &root,
            "macro_bypass.rs",
            "\
#![forbid(unsafe_code)]

const S1: &str = stringify!(#![cfg(test)]);

fn f() {
    let _ = stringify!(#![cfg(test)]);
    let _ = stringify! { #![cfg(test)] Instant::now() };
    let _ = std::time::Instant::now();
}
",
        );

        let targets = [BoundaryTarget::strict("macro_bypass.rs")];
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        assert!(
            err.contains("macro_bypass.rs:7: forbidden ambient monotonic clock `Instant::now`"),
            "{err}"
        );
        assert!(
            err.contains("macro_bypass.rs:8: forbidden ambient monotonic clock `Instant::now`"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cfg_test_on_crate_path_and_const_block_does_not_swallow_production_code() {
        let root = temp_repo_root("crate-and-const-block");
        write_src(
            &root,
            "no_swallow.rs",
            "\
#![forbid(unsafe_code)]

#[cfg(test)]
crate::some_macro! {
    let _ = Instant::now();
}

fn after_crate_macro() {
    let _ = tokio::runtime::Runtime::new();
}

fn const_block_case() {
    #[cfg(test)]
    const {
        let _ = Instant::now();
    }
    let _ = std::fs::read(\"secret\");
}
",
        );

        let targets = [BoundaryTarget::strict("no_swallow.rs")];
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        assert!(
            err.contains("no_swallow.rs:9: forbidden async runtime `tokio`"),
            "{err}"
        );
        assert!(
            err.contains("no_swallow.rs:17: forbidden filesystem I/O `std::fs`"),
            "{err}"
        );
        assert!(
            !err.contains("Instant::now"),
            "#[cfg(test)] constructs should be skipped:\n{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handles_unclosed_attributes_at_eof_without_panicking() {
        let root = temp_repo_root("unclosed-eof");
        for (name, content) in [
            ("unclosed_inner.rs", "#!["),
            ("unclosed_outer.rs", "#["),
            ("unclosed_inner_cfg.rs", "#![cfg("),
            ("unclosed_outer_cfg.rs", "#[cfg("),
            ("unclosed_forbid.rs", "#![forbid(unsafe_code"),
        ] {
            write_src(&root, name, content);
            let targets = [BoundaryTarget::strict(name)];
            let err = check_repo_boundaries(&root, &targets).unwrap_err();
            assert!(
                err.contains("missing leading root `#![forbid(unsafe_code)]`"),
                "{err}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_super_relative_paths_resolving_to_clock_entropy_or_runtime() {
        let root = temp_repo_root("super-paths");
        write_src(
            &root,
            "leaf.rs",
            "\
#![forbid(unsafe_code)]

use super::clock::MonoClock;
use super::entropy::random_u64;
use super::runtime::RuntimePoll;

fn exprs() {
    let _ = super::clock::MonoClock::system();
    let _ = super::runtime::fake::FakeRuntime::new();
}
",
        );
        write_src(
            &root,
            "nested/deep.rs",
            "\
#![forbid(unsafe_code)]

use super::super::clock::MonoClock;

mod inner {
    use super::super::super::entropy::random_u64;
    fn f() {
        let _ = super::super::super::runtime::RuntimePoll;
    }
}
",
        );
        write_src(
            &root,
            "core/sibling.rs",
            "\
#![forbid(unsafe_code)]

// Resolves to `crate::core::entropy`, NOT `crate::entropy` — must pass.
use super::entropy::SplitMix64;
pub fn ok() -> SplitMix64 { SplitMix64::new(0) }
",
        );

        let err = check_repo_boundaries(
            &root,
            &[
                BoundaryTarget::strict("leaf.rs"),
                BoundaryTarget::strict("nested/deep.rs"),
            ],
        )
        .unwrap_err();
        for expected in [
            "leaf.rs:3: forbidden ambient clock module `crate::clock` (via `super::`)",
            "leaf.rs:4: forbidden ambient entropy module `crate::entropy` (via `super::`)",
            "leaf.rs:5: forbidden runtime module `crate::runtime` (via `super::`)",
            "leaf.rs:8: forbidden ambient clock module `crate::clock` (via `super::`)",
            "leaf.rs:9: forbidden runtime module `crate::runtime` (via `super::`)",
            "nested/deep.rs:3: forbidden ambient clock module `crate::clock` (via `super::`)",
            "nested/deep.rs:6: forbidden ambient entropy module `crate::entropy` (via `super::`)",
            "nested/deep.rs:8: forbidden runtime module `crate::runtime` (via `super::`)",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let ok =
            check_repo_boundaries(&root, &[BoundaryTarget::strict("core/sibling.rs")]).unwrap();
        assert_eq!(ok.files_checked, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_std_thread_aliasing_and_glob_import_bypasses() {
        let root = temp_repo_root("alias-glob");
        write_src(
            &root,
            "bypass.rs",
            "\
#![forbid(unsafe_code)]

extern crate std as s_ext;
use std as s;
use std::{self as s2};
use std::*;
use std::thread;
use std::thread::*;
use std::io::*;
use crate::*;
use super::*;

fn f() {
    let _ = std::thread::current();
    let _ = thread::spawn(|| {});
}
",
        );

        let err = check_repo_boundaries(&root, &[BoundaryTarget::strict("bypass.rs")]).unwrap_err();
        for expected in [
            "bypass.rs:3: forbidden `extern crate std`",
            "bypass.rs:4: forbidden aliased `std` import",
            "bypass.rs:5: forbidden aliased `std` import",
            "bypass.rs:6: forbidden glob import `std::*`",
            "bypass.rs:7: forbidden OS threading `std::thread`",
            "bypass.rs:8: forbidden OS threading `std::thread`",
            "bypass.rs:9: forbidden glob import `std::io::*`",
            "bypass.rs:10: forbidden glob import `crate::*`",
            "bypass.rs:11: forbidden glob import `super::*`",
            "bypass.rs:14: forbidden OS threading `std::thread`",
            "bypass.rs:15: forbidden OS threading `thread::spawn`",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scoped_time_exception_catches_ufcs_aliases_self_now_and_time_module_alias() {
        let root = temp_repo_root("time-exception");
        write_src(
            &root,
            "core/time.rs",
            "\
#![forbid(unsafe_code)]

use std::time::{Duration, Instant, SystemTime};

pub(crate) fn convert(a: Instant, b: Instant, s: SystemTime) -> (Duration, SystemTime) {
    (a.saturating_duration_since(b), s)
}
",
        );

        let targets = [BoundaryTarget::allowing_std_time_types("core/time.rs")];
        let summary = check_repo_boundaries(&root, &targets).unwrap();
        assert_eq!(summary.targets_checked, 1);
        assert_eq!(summary.files_checked, 1);

        write_src(
            &root,
            "core/time.rs",
            "\
#![forbid(unsafe_code)]

use std::time as t;
use std::time::{self as t2, Duration, Instant as MyClock, SystemTime};

type I = Instant;

struct S;
impl S {
    fn bad(a: MyClock) {
        let _ = Instant::now();
        let _ = SystemTime::now();
        let _ = <Instant>::now();
        let _ = I::now();
        let _ = Self::now();
        let _ = a.elapsed();
        let _ = Instant::elapsed(&a);
        let _ = <SystemTime>::elapsed(&SystemTime::UNIX_EPOCH);
    }
}
",
        );
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        for expected in [
            "core/time.rs:3: forbidden aliased `std::time` import",
            "core/time.rs:4: forbidden aliased `std::time` import",
            "core/time.rs:4: forbidden aliased platform clock import `std::time::Instant`",
            "core/time.rs:11: forbidden ambient monotonic clock `Instant::now`",
            "core/time.rs:12: forbidden ambient wall clock `SystemTime::now`",
            "core/time.rs:13: forbidden ambient clock call `::now`",
            "core/time.rs:14: forbidden ambient clock call `::now`",
            "core/time.rs:15: forbidden ambient clock call `::now`",
            "core/time.rs:16: forbidden ambient clock read `.elapsed()`",
            "core/time.rs:17: forbidden ambient monotonic clock `Instant::elapsed`",
            "core/time.rs:18: forbidden ambient clock call `::elapsed`",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_path_attribute_include_macro_and_unscanned_or_test_named_external_mod() {
        let root = temp_repo_root("mod-path-include");
        write_src(
            &root,
            "single.rs",
            "\
#![forbid(unsafe_code)]

#[path = \"../clock/coarse.rs\"]
mod sneaky;

#[cfg_attr(unix, path = \"../clock/coarse.rs\")]
mod sneaky_cfg;

mod unscanned_child;

fn bad() {
    include!(\"../clock/coarse.rs\");
}
",
        );
        write_src(
            &root,
            "dirmod/mod.rs",
            "\
#![forbid(unsafe_code)]

mod tests;
mod extra_tests;
mod fuzz_harness;
",
        );

        let err = check_repo_boundaries(
            &root,
            &[
                BoundaryTarget::strict("single.rs"),
                BoundaryTarget::strict("dirmod"),
            ],
        )
        .unwrap_err();
        for expected in [
            "single.rs:3: forbidden `#[path]` attribute",
            "single.rs:4: production `mod sneaky;` resolves outside scanned Sans-IO files",
            "single.rs:6: forbidden `#[path]` attribute",
            "single.rs:9: production `mod unscanned_child;` resolves outside scanned Sans-IO files",
            "single.rs:12: forbidden `include!` macro",
            "dirmod/mod.rs:3: production `mod tests;` references skipped test/fuzz module name",
            "dirmod/mod.rs:4: production `mod extra_tests;` references skipped test/fuzz module name",
            "dirmod/mod.rs:5: production `mod fuzz_harness;` references skipped test/fuzz module name",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_flat_and_grouped_forbidden_imports_and_calls() {
        let root = temp_repo_root("forbidden-imports");
        write_src(
            &root,
            "bad.rs",
            "\
#![forbid(unsafe_code)]

use std::collections::hash_map::RandomState;
use std::time::{Duration, Instant};
use std::time::{self, SystemTime as Wall};
use std::{fs::File, net::{IpAddr, TcpStream, UdpSocket}, process::Command, thread::sleep};
use crate::{clock::MonoClock, entropy::random_u64, runtime::RuntimePoll};
use tokio::task::spawn;
use smol::Timer;
use compio_runtime::Runtime;
use async_io::Timer as AsyncIoTimer;
use async_net::TcpListener;
use getrandom::fill;

fn bad_calls() {
    let _ = Instant::now();
    let _ = SystemTime::now();
    let _ = crate::clock::MonoClock::system();
    let _ = tokio::runtime::Runtime::new();
    let _ = std::fs::read(\"x\");
    let _ = std::process::Command::new(\"x\");
    std::thread::sleep(Duration::from_secs(1));
    unsafe {}
}
",
        );

        let err = check_repo_boundaries(&root, &[BoundaryTarget::strict("bad.rs")]).unwrap_err();
        for expected in [
            "bad.rs:3: forbidden ambient entropy `RandomState`",
            "bad.rs:4: forbidden platform clock import `std::time::Instant`",
            "bad.rs:5: forbidden platform clock import `std::time::SystemTime`",
            "bad.rs:6: forbidden filesystem I/O `std::fs`",
            "bad.rs:6: forbidden OS socket I/O `TcpStream`",
            "bad.rs:6: forbidden OS socket I/O `UdpSocket`",
            "bad.rs:6: forbidden process I/O `std::process`",
            "bad.rs:6: forbidden OS threading `std::thread`",
            "bad.rs:7: forbidden ambient clock module `crate::clock`",
            "bad.rs:7: forbidden ambient entropy module `crate::entropy`",
            "bad.rs:7: forbidden runtime module `crate::runtime`",
            "bad.rs:8: forbidden async runtime `tokio`",
            "bad.rs:9: forbidden async runtime `smol`",
            "bad.rs:10: forbidden async runtime `compio_runtime`",
            "bad.rs:11: forbidden async reactor `async_io`",
            "bad.rs:12: forbidden async networking `async_net`",
            "bad.rs:13: forbidden ambient entropy `getrandom`",
            "bad.rs:16: forbidden ambient monotonic clock `Instant::now`",
            "bad.rs:17: forbidden ambient wall clock `SystemTime::now`",
            "bad.rs:18: forbidden ambient clock module `crate::clock`",
            "bad.rs:19: forbidden async runtime `tokio`",
            "bad.rs:20: forbidden filesystem I/O `std::fs`",
            "bad.rs:21: forbidden process I/O `std::process`",
            "bad.rs:22: forbidden OS threading `std::thread`",
            "bad.rs:23: forbidden `unsafe` in pure Sans-IO module",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_extended_os_io_env_unix_sockets_stdio_and_runtime_crates() {
        let root = temp_repo_root("extended-bans");
        write_src(
            &root,
            "bad.rs",
            "\
#![forbid(unsafe_code)]

use std::env::var;
use std::io::{stdin, stdout, stderr};
use std::os::unix::net::{UnixStream, UnixListener, UnixDatagram};
use wasi::http;
use blocking::unblock;
use socket2::Socket;
use quinn_udp::UdpSocketState;
use rustls_native_certs::load_native_certs;
use wasmtime::Engine;
use wasmtime_wasi::WasiCtx;
use tokio_util::sync::CancellationToken;
use libc::c_int;
use windows_sys::Win32;
use system_configuration::core_foundation;

fn bad_calls() {
    let _ = std::env::args();
    let _ = std::io::stdin();
    let _ = io::stdout();
    let _ = io::stderr();
    let _ = UnixStream::connect(\"/tmp/s\");
    let _ = blocking::unblock(|| {});
    let _ = libc::getpid();
}
",
        );

        let err = check_repo_boundaries(&root, &[BoundaryTarget::strict("bad.rs")]).unwrap_err();
        for expected in [
            "bad.rs:3: forbidden process environment I/O `std::env`",
            "bad.rs:4: forbidden standard stream I/O `io::stdin`",
            "bad.rs:4: forbidden standard stream I/O `io::stdout`",
            "bad.rs:4: forbidden standard stream I/O `io::stderr`",
            "bad.rs:5: forbidden OS socket I/O `UnixStream`",
            "bad.rs:5: forbidden OS socket I/O `UnixListener`",
            "bad.rs:5: forbidden OS socket I/O `UnixDatagram`",
            "bad.rs:6: forbidden WASI I/O crate `wasi`",
            "bad.rs:7: forbidden blocking threadpool crate `blocking`",
            "bad.rs:8: forbidden OS socket crate `socket2`",
            "bad.rs:9: forbidden OS UDP socket crate `quinn_udp`",
            "bad.rs:10: forbidden OS certificate store crate `rustls_native_certs`",
            "bad.rs:11: forbidden Wasmtime runtime crate `wasmtime`",
            "bad.rs:12: forbidden Wasmtime runtime crate `wasmtime_wasi`",
            "bad.rs:13: forbidden async runtime `tokio_util`",
            "bad.rs:14: forbidden OS/FFI crate `libc`",
            "bad.rs:15: forbidden OS/FFI crate `windows_sys`",
            "bad.rs:16: forbidden macOS system configuration crate `system_configuration`",
            "bad.rs:19: forbidden process environment I/O `std::env`",
            "bad.rs:20: forbidden standard stream I/O `io::stdin`",
            "bad.rs:21: forbidden standard stream I/O `io::stdout`",
            "bad.rs:22: forbidden standard stream I/O `io::stderr`",
            "bad.rs:23: forbidden OS socket I/O `UnixStream`",
            "bad.rs:24: forbidden blocking threadpool crate `blocking`",
            "bad.rs:25: forbidden OS/FFI crate `libc`",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_hyper_and_hyper_util_imports_and_paths() {
        let root = temp_repo_root("hyper-bans");
        write_src(
            &root,
            "bad_hyper.rs",
            "\
#![forbid(unsafe_code)]

use hyper::rt::Read;
use hyper_util::client::legacy::Client;
use hyper_rustls::HttpsConnector;

extern crate hyper;

fn touch() {
    let _ = hyper::http::StatusCode::OK;
    let _ = hyper_util::rt::TokioExecutor::new();
    let _ = hyper_rustls::ConfigBuilderExt::with_native_roots;
}
",
        );

        let err =
            check_repo_boundaries(&root, &[BoundaryTarget::strict("bad_hyper.rs")]).unwrap_err();
        for expected in [
            "bad_hyper.rs:3: forbidden HTTP runtime crate `hyper`",
            "bad_hyper.rs:4: forbidden HTTP runtime crate `hyper_util`",
            "bad_hyper.rs:5: forbidden HTTP runtime crate `hyper_rustls`",
            "bad_hyper.rs:7: forbidden HTTP runtime crate `hyper`",
            "bad_hyper.rs:10: forbidden HTTP runtime crate `hyper`",
            "bad_hyper.rs:11: forbidden HTTP runtime crate `hyper_util`",
            "bad_hyper.rs:12: forbidden HTTP runtime crate `hyper_rustls`",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handles_complex_cfg_test_generics_let_else_and_if_else_chains() {
        let root = temp_repo_root("complex-cfg-test");
        write_src(
            &root,
            "complex.rs",
            "\
#![forbid(unsafe_code)]

use std::collections::HashMap;

struct S {
    #[cfg(test)]
    map: HashMap<String, Instant>,
    #[cfg(test)]
    arr: [u8; { 1 }],
    ok: usize,
}

#[cfg(test)]
fn const_generic<const N: usize = { 1 }>() -> Result<HashMap<String, Instant>, ()> {
    let _ = Instant::now();
    Ok(HashMap::new())
}

#[cfg(test)]
impl Trait<{ 1 }> for S {
    fn run() {
        let _ = Instant::now();
    }
}

pub fn f(cond: bool, opt: Option<usize>) -> usize {
    #[cfg(test)]
    let x = {
        let _ = Instant::now();
        1
    };

    #[cfg(test)]
    let Some(_v) = opt else {
        let _ = SystemTime::now();
        return 0;
    };

    #[cfg(test)]
    if cond && 1 < 2 {
        let _ = Instant::now();
    } else if 2 < 3 {
        let _ = SystemTime::now();
    } else {
        let _ = tokio::runtime::Runtime::new();
    }

    let _ = (cond, opt);
    1
}
",
        );

        let summary =
            check_repo_boundaries(&root, &[BoundaryTarget::strict("complex.rs")]).unwrap();
        assert_eq!(summary.files_checked, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handles_raw_lifetimes_numeric_literals_fuzz_dirs_and_unknown_cfg_predicates() {
        let root = temp_repo_root("lexer-and-cfg-edge-cases");
        write_src(
            &root,
            "edge/mod.rs",
            "\
#![forbid(unsafe_code)]

pub fn lifetimes_and_numbers<'r#unsafe, 'r#tokio>(x: &'r#unsafe [u8]) -> usize {
    let _a = 0xdead_beef_u64;
    let _b = 1_000usize;
    let _c = 1.5e-3f64;
    let _d = 0..10;
    let _e = 123unsafe;
    x.len()
}

#[cfg(all(foo(test), unix))]
fn unknown_cfg_predicate_not_skipped() {
    let _ = std::time::Instant::now();
}
",
        );
        write_src(
            &root,
            "edge/my_fuzz_harness/support.rs",
            "use std::time::Instant;\nfn f() { let _ = Instant::now(); }\n",
        );

        let err = check_repo_boundaries(&root, &[BoundaryTarget::strict("edge")]).unwrap_err();
        assert!(
            err.contains("edge/mod.rs:14: forbidden ambient monotonic clock `Instant::now`"),
            "{err}"
        );
        assert!(
            !err.contains("unsafe"),
            "raw lifetime `'r#unsafe` or numeric suffix `123unsafe` false-positived:\n{err}"
        );
        assert!(
            !err.contains("my_fuzz_harness"),
            "fuzz_harness subdir should be skipped:\n{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_duplicate_and_overlapping_registry_targets() {
        let root = temp_repo_root("registry-overlap");
        write_src(&root, "dir/mod.rs", "#![forbid(unsafe_code)]\nmod sub;\n");
        write_src(&root, "dir/sub.rs", "#![forbid(unsafe_code)]\n");

        let targets = [
            BoundaryTarget::strict("dir"),
            BoundaryTarget::strict("dir"),
            BoundaryTarget::strict("dir/sub.rs"),
        ];
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        assert!(
            err.contains("crates/aioduct/src/dir:1: duplicate registered boundary target"),
            "{err}"
        );
        assert!(
            err.contains(
                "crates/aioduct/src/dir/sub.rs:1: registered boundary target overlaps directory target `dir`"
            ),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_stale_paths_and_missing_mod_rs() {
        let root = temp_repo_root("stale-paths");
        fs::create_dir_all(root.join(AIODUCT_SRC_REL).join("empty_dir")).unwrap();

        let targets = [
            BoundaryTarget::strict("missing.rs"),
            BoundaryTarget::strict("missing_dir"),
            BoundaryTarget::strict("empty_dir"),
        ];
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        assert!(
            err.contains("missing.rs:1: registered Sans-IO file does not exist"),
            "{err}"
        );
        assert!(
            err.contains("missing_dir:1: registered Sans-IO directory does not exist"),
            "{err}"
        );
        assert!(
            err.contains("empty_dir/mod.rs:1: registered Sans-IO directory is missing `mod.rs`"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ignores_comments_strings_char_literals_cfg_test_fuzz_and_test_files() {
        let root = temp_repo_root("no-false-positives");
        write_src(
            &root,
            "clean/mod.rs",
            r####"//! Docs mentioning Instant::now(), tokio::spawn, crate::clock::MonoClock, unsafe.

#![forbid(unsafe_code)]

/* outer comment
   /* nested block comment:
      use std::time::Instant;
      use tokio::net::TcpStream;
   */
   still inside block comment: SystemTime::now() RandomState getrandom::fill
*/

#[cfg(any(test, feature = "__fuzz"))]
use std::time::SystemTime;

#[cfg(all(test, not(target_arch = "wasm32")))]
use std::time::Instant;

struct Holder<'a> {
    data: &'a [u8],
    #[cfg(test)]
    debug_clock: Instant,
}

pub fn clean_iter<'a>(h: &'a Holder<'a>) -> impl Iterator<Item = &'a u8> + use<'a> {
    let _s1 = "Instant::now() \"tokio::spawn\" crate::clock::MonoClock";
    let _s2 = r#"std::time::SystemTime RandomState unsafe {}"#;
    let _s3 = br##"compio::runtime::Runtime std::fs::read"##;
    let _c1 = '"';
    let _c2 = '\'';
    let _c3 = b'\'';
    let _c4 = '/';
    h.data.iter()
}

#[cfg(any(test, feature = "__fuzz"))]
fn test_or_fuzz_helper() {
    let _ = SystemTime::now();
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
pub(crate) mod fuzz_harness {
    use std::time::SystemTime;
    pub fn run() {
        let _ = SystemTime::now();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use tokio::runtime::Runtime;

    #[test]
    fn smoke() {
        let _ = Instant::now();
        let _ = Runtime::new();
    }
}
"####,
        );
        write_src(
            &root,
            "clean/tests.rs",
            "use std::time::Instant;\nfn t() { let _ = Instant::now(); }\n",
        );
        write_src(&root, "clean/foo_tests.rs", "use tokio::net::TcpStream;\n");
        write_src(
            &root,
            "clean/tests/helper.rs",
            "use crate::clock::MonoClock;\n",
        );
        write_src(
            &root,
            "clean/fuzz_harness.rs",
            "use std::time::SystemTime;\n",
        );

        let targets = [BoundaryTarget::strict("clean")];
        let summary = check_repo_boundaries(&root, &targets).unwrap();
        assert_eq!(summary.targets_checked, 1);
        assert_eq!(summary.files_checked, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn does_not_skip_cfg_that_can_be_active_in_production() {
        let root = temp_repo_root("prod-cfg");
        write_src(
            &root,
            "prod_cfg.rs",
            "\
#![forbid(unsafe_code)]

#[cfg(any(test, feature = \"tokio\"))]
use tokio::net::TcpStream;

#[cfg(not(test))]
fn prod_only() {
    let _ = std::time::Instant::now();
}
",
        );

        let targets = [BoundaryTarget::strict("prod_cfg.rs")];
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        assert!(
            err.contains("prod_cfg.rs:4: forbidden async runtime `tokio`"),
            "{err}"
        );
        assert!(
            err.contains("prod_cfg.rs:8: forbidden ambient monotonic clock `Instant::now`"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scopes_inner_cfg_test_to_enclosing_module_block() {
        let root = temp_repo_root("inner-cfg-block");
        write_src(
            &root,
            "mixed.rs",
            "\
#![forbid(unsafe_code)]

use std::time::*;
extern crate tokio;

#[cfg(test)]
const TEST_ONLY_BLOCK_INIT: usize = {
    let _ = Instant::now();
    1
};

mod inner_tests {
    #![cfg(test)]
    use crate::clock::MonoClock;
    fn ignored() {
        let _ = MonoClock::system();
    }
}

fn after_inner_tests() {
    let _ = crate::entropy::random_u64();
}
",
        );

        let targets = [BoundaryTarget::strict("mixed.rs")];
        let err = check_repo_boundaries(&root, &targets).unwrap_err();
        assert!(
            err.contains("mixed.rs:3: forbidden glob import `std::time::*`"),
            "{err}"
        );
        assert!(
            err.contains("mixed.rs:4: forbidden async runtime `tokio`"),
            "{err}"
        );
        assert!(
            err.contains("mixed.rs:21: forbidden ambient entropy module `crate::entropy`"),
            "{err}"
        );
        assert!(
            !err.contains("MonoClock"),
            "inner #![cfg(test)] leaked:\n{err}"
        );
        assert!(
            !err.contains("Instant::now"),
            "#[cfg(test)] const block leaked:\n{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cfg_test_comparison_does_not_swallow_following_items_while_preserving_type_generics() {
        let root = temp_repo_root("bounded-generics");
        write_src(
            &root,
            "bounded.rs",
            "\
#![forbid(unsafe_code)]

use std::collections::HashMap;

struct Holder {
    #[cfg(test)]
    map: HashMap<String, Instant>,
    #[cfg(test)]
    callback: Box<dyn Fn(u8) -> Instant>,
    ok: usize,
}

fn comparisons(a: usize, b: usize, c: usize, d: usize) {
    let _tup = (
        #[cfg(test)]
        a < b,
        Instant::now(),
    );
    let _tup2 = (
        #[cfg(test)]
        a < b,
        c > d,
        SystemTime::now(),
    );
    let _arr = [
        #[cfg(test)]
        a < b,
        tokio::runtime::Runtime::new(),
    ];
    let _lit = S {
        #[cfg(test)]
        flag: a < b,
        bad: std::fs::read(\"secret\"),
    };
    let _m = match a {
        #[cfg(test)]
        _ if a < b => 1,
        _ => std::process::Command::new(\"sh\"),
    };
    let _ = (a, b, c, d);
}
",
        );

        let err =
            check_repo_boundaries(&root, &[BoundaryTarget::strict("bounded.rs")]).unwrap_err();
        for expected in [
            "bounded.rs:17: forbidden ambient monotonic clock `Instant::now`",
            "bounded.rs:23: forbidden ambient wall clock `SystemTime::now`",
            "bounded.rs:28: forbidden async runtime `tokio`",
            "bounded.rs:33: forbidden filesystem I/O `std::fs`",
            "bounded.rs:38: forbidden process I/O `std::process`",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }
        assert!(
            !err.contains("bounded.rs:7") && !err.contains("bounded.rs:9"),
            "#[cfg(test)] generic fields caused false positive:\n{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_rust_2024_unsafe_attributes_and_aliased_include_imports() {
        let root = temp_repo_root("unsafe-attr-and-include-import");
        write_src(
            &root,
            "attrs_and_include.rs",
            "\
#![forbid(unsafe_code)]

use core::include as inc;
use std::include as inc2;
use core::*;

#[unsafe(no_mangle)]
pub extern \"C\" fn bad_sym() {}

#[cfg_attr(unix, unsafe(export_name = \"sneaky\"))]
pub fn bad_cfg_attr() {}
",
        );

        let err = check_repo_boundaries(&root, &[BoundaryTarget::strict("attrs_and_include.rs")])
            .unwrap_err();
        for expected in [
            "attrs_and_include.rs:3: forbidden `include!` import `core::include`",
            "attrs_and_include.rs:4: forbidden `include!` import `std::include`",
            "attrs_and_include.rs:5: forbidden glob import `core::*`",
            "attrs_and_include.rs:7: forbidden `unsafe` in pure Sans-IO module",
            "attrs_and_include.rs:10: forbidden `unsafe` in pure Sans-IO module",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn real_repository_passes_instant_allowlist() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under the workspace root");
        let summary = check_instant_allowlist(repo_root, PRODUCTION_INSTANT_ALLOWLIST)
            .expect("production Instant allowlist in repository must pass cleanly");
        assert_eq!(
            summary.allowlisted_files,
            PRODUCTION_INSTANT_ALLOWLIST.len()
        );
        assert_eq!(summary.ambient_now_files, 5);
        assert_eq!(summary.type_only_files, 5);
        assert!(summary.production_files_checked > 100);
    }

    #[test]
    fn instant_gate_rejects_unauthorized_std_and_tokio_instant_and_aliases() {
        let root = temp_repo_root("instant-unauthorized");
        write_src(
            &root,
            "lib.rs",
            "mod direct;\nmod imported;\nmod aliased;\nmod tokio_use;\nmod glob_use;\nmod observer;\n",
        );
        write_src(
            &root,
            "direct.rs",
            "pub fn f() { let _ = std::time::Instant::now(); let _: Option<::std::time::Instant> = None; }\n",
        );
        write_src(
            &root,
            "imported.rs",
            "use std::time::{Duration, Instant};\npub fn f(t: Instant) -> Duration { t.elapsed() }\n",
        );
        write_src(
            &root,
            "aliased.rs",
            "use std as s;\nuse s::time as t;\nuse t::Instant as ClockInst;\npub fn f() { let _ = <ClockInst>::now(); }\n",
        );
        write_src(
            &root,
            "tokio_use.rs",
            "pub fn f() { let _ = tokio::time::Instant::now(); }\n",
        );
        write_src(&root, "glob_use.rs", "use std::time::*;\npub fn f() {}\n");
        // `observer::Instant` (custom struct, not `std::time::Instant`) must NOT false-positive.
        write_src(
            &root,
            "observer/mod.rs",
            "mod child;\npub struct Instant;\nimpl Instant { pub fn now() -> Self { Self } }\n",
        );
        write_src(
            &root,
            "observer/child.rs",
            "use super::Instant;\npub fn sample() -> Instant { Instant::now() }\n",
        );

        let err = check_instant_allowlist(&root, &[]).unwrap_err();
        for expected in [
            "direct.rs:1: forbidden ambient platform clock `Instant::now`",
            "imported.rs:1: forbidden platform clock import `std::time::Instant`",
            "aliased.rs:3: forbidden platform clock import `t::Instant`",
            "aliased.rs:4: forbidden ambient platform clock `Instant::now`",
            "tokio_use.rs:1: forbidden ambient platform clock `Instant::now`",
            "glob_use.rs:1: forbidden glob import `std::time::*`",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }
        assert!(
            !err.contains("observer/"),
            "custom observer::Instant must not trigger platform Instant gate:\n{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn instant_gate_enforces_type_only_boundary_and_ratchets_stale_or_overbroad_entries() {
        let root = temp_repo_root("instant-type-only-and-ratchet");
        write_src(
            &root,
            "lib.rs",
            "mod type_only_bad;\nmod type_alias_bad;\nmod elapsed_bad;\nmod observer_ok;\nmod stale;\nmod overbroad;\n#[cfg(test)]\nmod fake_test;\n",
        );
        write_src(
            &root,
            "type_only_bad.rs",
            "use std::time::Instant;\npub fn f() -> Instant { Instant::now() }\n",
        );
        write_src(
            &root,
            "type_alias_bad.rs",
            "use std::time::Instant;\ntype Raw = Instant;\npub fn f() -> Raw { Raw::now() }\n",
        );
        write_src(
            &root,
            "elapsed_bad.rs",
            "use std::time::Instant;\npub fn f(t: Instant) { let _ = t.elapsed(); }\n",
        );
        write_src(
            &root,
            "observer_ok.rs",
            "pub struct Instant(std::time::Instant);\nimpl Instant {\n    pub fn now() -> Self { unimplemented!() }\n    pub fn as_precise(self) -> std::time::Instant { self.0 }\n}\n",
        );
        write_src(&root, "stale.rs", "pub fn ok() -> usize { 1 }\n");
        write_src(
            &root,
            "overbroad.rs",
            "use std::time::Instant;\npub fn id(i: Instant) -> Instant { i }\n",
        );
        write_src(
            &root,
            "fake_test.rs",
            "pub fn f() { let _ = std::time::Instant::now(); }\n",
        );

        let allow = [
            InstantAllowEntry::type_only("elapsed_bad.rs"),
            InstantAllowEntry::type_only("observer_ok.rs"),
            InstantAllowEntry::ambient_now("overbroad.rs"),
            InstantAllowEntry::type_only("stale.rs"),
            InstantAllowEntry::type_only("type_alias_bad.rs"),
            InstantAllowEntry::type_only("type_only_bad.rs"),
        ];
        let err = check_instant_allowlist(&root, &allow).unwrap_err();
        for expected in [
            "type_only_bad.rs:2: forbidden ambient platform clock `Instant::now` in type-only Instant boundary file",
            "type_alias_bad.rs:3: forbidden ambient platform clock `Instant::now` in type-only Instant boundary file",
            "elapsed_bad.rs:2: forbidden ambient clock read `.elapsed()` in type-only Instant boundary file",
            "stale.rs:1: stale Instant allowlist entry",
            "overbroad.rs:1: over-broad Instant allowlist entry",
        ] {
            assert!(err.contains(expected), "missing `{expected}` in:\n{err}");
        }
        assert!(
            !err.contains("observer_ok.rs"),
            "observer-style qualified type-only Instant must pass:\n{err}"
        );
        assert!(
            !err.contains("fake_test.rs"),
            "#[cfg(test)] module must not be scanned as production:\n{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn instant_gate_ignores_cfg_test_and_fuzz_and_rejects_unsorted_or_missing_allowlist() {
        let root = temp_repo_root("instant-cfg-and-hygiene");
        write_src(&root, "lib.rs", "mod a_ok;\nmod b_ok;\n");
        write_src(
            &root,
            "a_ok.rs",
            "pub fn prod() -> usize { 1 }\n#[cfg(test)]\nmod tests { use std::time::Instant; fn t() { let _ = Instant::now(); } }\n#[cfg(feature = \"__fuzz\")]\nfn fuzz() { let _ = std::time::Instant::now(); }\n",
        );
        write_src(
            &root,
            "b_ok.rs",
            "use std::time::Instant;\npub fn now() -> Instant { Instant::now() }\n",
        );

        assert!(
            check_instant_allowlist(&root, &[InstantAllowEntry::ambient_now("b_ok.rs")]).is_ok()
        );

        let bad_allow = [
            InstantAllowEntry::ambient_now("b_ok.rs"),
            InstantAllowEntry::type_only("a_missing.rs"),
        ];
        let err = check_instant_allowlist(&root, &bad_allow).unwrap_err();
        assert!(err.contains("must be sorted ascending"), "{err}");
        assert!(
            err.contains("is not a reachable production module"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
