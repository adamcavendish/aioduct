#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const AIODUCT_MANIFEST_REL: &str = "crates/aioduct/Cargo.toml";
const CRATES_DIR_REL: &str = "crates";

const TRACKED_HYPER_CRATES: &[&str] = &["hyper", "hyper-util"];

/// Production crates actively migrating off `hyper`.
///
/// Every entry here is strictly ratcheted: once a crate removes its production
/// dependency on `hyper`, `check-dep-boundaries` fails until the entry is
/// deleted from this table so `hyper` can never regress back in.
const MIGRATING_HYPER_ALLOWLIST: &[(&str, &str)] = &[
    ("crates/aioduct/Cargo.toml", "hyper"),
    ("crates/aioduct-dpdk-net/Cargo.toml", "hyper"),
    ("crates/aioduct-dpdk/Cargo.toml", "hyper"),
];

/// Workspace test and benchmark infrastructure crates permitted to depend on
/// `hyper` (and `hyper-util` for benchmark comparison baselines).
const INFRA_HYPER_ALLOWLIST: &[(&str, &str)] = &[
    ("crates/aioduct-test-server/Cargo.toml", "hyper"),
    ("crates/aioduct-test-support/Cargo.toml", "hyper"),
    ("crates/aioduct-bench/Cargo.toml", "hyper"),
    ("crates/aioduct-bench/Cargo.toml", "hyper-util"),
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

    let summary = check_repo_dep_boundaries(&root)?;
    println!(
        "verified dependency boundaries across {} crate manifests (compio backend + hyper ratchet)",
        summary.manifests_checked
    );
    Ok(())
}

fn print_help() {
    eprintln!(
        "\
Usage: cargo xtask check-dep-boundaries [--root <PATH>]

Verify workspace Cargo dependency boundaries:
  1. `crates/aioduct/Cargo.toml` enables both `io-uring` and `polling` on
     `compio-driver` in `[dependencies]` or a Linux-applicable target section,
     and `bytes` on `compio-buf`.
  2. Production dependency sections (`[dependencies]` and
     `[target.*.dependencies]`) across `crates/*/Cargo.toml` obey the
     strictly ratcheted `hyper` / `hyper-util` allowlist."
    );
}

#[derive(Debug, PartialEq, Eq)]
struct DepBoundarySummary {
    manifests_checked: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProdDepEntry {
    section: String,
    target_cfg: Option<String>,
    key: String,
    package: Option<String>,
    features: BTreeSet<String>,
}

impl ProdDepEntry {
    fn effective_package(&self) -> &str {
        self.package.as_deref().unwrap_or(&self.key)
    }

    fn applies_to_linux(&self) -> bool {
        match &self.target_cfg {
            None => true,
            Some(cfg) => cfg_applies_to_linux(cfg),
        }
    }
}

fn check_repo_dep_boundaries(root: &Path) -> Result<DepBoundarySummary, String> {
    let manifests = discover_crate_manifests(root)?;
    if manifests.is_empty() {
        return Err(format!(
            "no crate manifests found under `{}`",
            root.join(CRATES_DIR_REL).display()
        ));
    }

    let mut parsed_manifests: BTreeMap<String, Vec<ProdDepEntry>> = BTreeMap::new();
    let mut violations = Vec::new();

    for (rel_path, full_path) in &manifests {
        let content = fs::read_to_string(full_path)
            .map_err(|err| format!("failed to read `{}`: {err}", full_path.display()))?;
        let deps = parse_production_dependencies(&content)
            .map_err(|err| format!("failed to parse `{rel_path}`: {err}"))?;
        parsed_manifests.insert(rel_path.clone(), deps);
    }

    verify_compio_backend_manifest(&parsed_manifests, &mut violations);
    verify_hyper_dependency_ratchet(
        &parsed_manifests,
        MIGRATING_HYPER_ALLOWLIST,
        INFRA_HYPER_ALLOWLIST,
        &mut violations,
    );

    if violations.is_empty() {
        Ok(DepBoundarySummary {
            manifests_checked: manifests.len(),
        })
    } else {
        violations.sort();
        violations.dedup();
        Err(format!(
            "dependency boundary check failed with {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ))
    }
}

fn discover_crate_manifests(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let crates_dir = root.join(CRATES_DIR_REL);
    let entries = fs::read_dir(&crates_dir)
        .map_err(|err| format!("failed to read `{}`: {err}", crates_dir.display()))?;

    let mut manifests = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|err| format!("failed to read entry in `{}`: {err}", crates_dir.display()))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("Cargo.toml");
        if manifest_path.is_file() {
            let rel = manifest_path
                .strip_prefix(root)
                .unwrap_or(&manifest_path)
                .to_string_lossy()
                .replace('\\', "/");
            manifests.push((rel, manifest_path));
        }
    }
    manifests.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(manifests)
}

fn verify_compio_backend_manifest(
    manifests: &BTreeMap<String, Vec<ProdDepEntry>>,
    violations: &mut Vec<String>,
) {
    let Some(deps) = manifests.get(AIODUCT_MANIFEST_REL) else {
        violations.push(format!(
            "`{AIODUCT_MANIFEST_REL}` is missing from workspace crates"
        ));
        return;
    };

    check_required_dep_features(
        AIODUCT_MANIFEST_REL,
        deps,
        "compio-driver",
        &["io-uring", "polling"],
        true,
        violations,
    );
    check_required_dep_features(
        AIODUCT_MANIFEST_REL,
        deps,
        "compio-buf",
        &["bytes"],
        true,
        violations,
    );
}

fn check_required_dep_features(
    manifest_rel: &str,
    deps: &[ProdDepEntry],
    package_name: &str,
    required_features: &[&str],
    require_linux_applicable: bool,
    violations: &mut Vec<String>,
) {
    let matching: Vec<&ProdDepEntry> = deps
        .iter()
        .filter(|dep| dep.effective_package() == package_name)
        .collect();

    if matching.is_empty() {
        violations.push(format!(
            "`{manifest_rel}` must declare `{package_name}` in production dependencies with features [{}]",
            required_features.join(", ")
        ));
        return;
    }

    let mut has_linux_entry = false;
    for entry in matching {
        if entry.applies_to_linux() {
            has_linux_entry = true;
        }
        let missing: Vec<&str> = required_features
            .iter()
            .copied()
            .filter(|feat| !entry.features.contains(*feat))
            .collect();
        if !missing.is_empty() {
            violations.push(format!(
                "`{manifest_rel}` `{}` entry `{}` ({package_name}) is missing required feature(s): [{}]",
                entry.section,
                entry.key,
                missing.join(", ")
            ));
        }
    }

    if require_linux_applicable && !has_linux_entry {
        violations.push(format!(
            "`{manifest_rel}` must declare `{package_name}` in `[dependencies]` or a Linux-applicable target dependency section"
        ));
    }
}

fn verify_hyper_dependency_ratchet(
    manifests: &BTreeMap<String, Vec<ProdDepEntry>>,
    migrating_allowlist: &[(&str, &str)],
    infra_allowlist: &[(&str, &str)],
    violations: &mut Vec<String>,
) {
    let allowed: BTreeSet<(&str, &str)> = migrating_allowlist
        .iter()
        .chain(infra_allowlist.iter())
        .copied()
        .collect();

    let mut observed: BTreeSet<(&str, &str)> = BTreeSet::new();

    for (manifest_rel, deps) in manifests {
        for dep in deps {
            let pkg = dep.effective_package();
            if !TRACKED_HYPER_CRATES.contains(&pkg) {
                continue;
            }
            observed.insert((manifest_rel.as_str(), pkg));
            if !allowed.contains(&(manifest_rel.as_str(), pkg)) {
                violations.push(format!(
                    "`{manifest_rel}` `{}` declares forbidden production dependency `{pkg}` (key `{}`)",
                    dep.section, dep.key
                ));
            }
        }
    }

    for &(manifest_rel, pkg) in migrating_allowlist {
        if !observed.contains(&(manifest_rel, pkg)) {
            violations.push(format!(
                "stale migrating allowlist entry (`{manifest_rel}`, `{pkg}`): `{manifest_rel}` no longer depends on `{pkg}` in production dependencies; remove it from `MIGRATING_HYPER_ALLOWLIST` in `xtask/src/dep_boundaries.rs` to tighten the ratchet"
            ));
        }
    }
}

// ── Target `cfg(...)` Linux-applicability evaluator ──────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

impl Tri {
    const fn from_bool(val: bool) -> Self {
        if val { Self::True } else { Self::False }
    }

    const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

fn cfg_applies_to_linux(cfg: &str) -> bool {
    let trimmed = cfg.trim();
    let Some(rest) = trimmed.strip_prefix("cfg(") else {
        return false;
    };
    let Some(inner) = rest.strip_suffix(')') else {
        return false;
    };
    // Require `Tri::True` across standard 64-bit Linux targets `(x86_64 | aarch64) × (gnu | musl)`
    // so non-Linux, single-arch, gnu-only/musl-only, or unknown-predicate negations fail closed.
    for arch in ["x86_64", "aarch64"] {
        for env in ["gnu", "musl"] {
            if eval_cfg_for_linux(inner, arch, env) != Tri::True {
                return false;
            }
        }
    }
    true
}

fn eval_cfg_for_linux(expr: &str, arch: &str, env: &str) -> Tri {
    let mut parser = CfgParser {
        src: expr.as_bytes(),
        pos: 0,
        arch,
        env,
    };
    let Ok(val) = parser.parse_expr() else {
        return Tri::False;
    };
    parser.skip_ws();
    if parser.pos == parser.src.len() {
        val
    } else {
        Tri::False
    }
}

struct CfgParser<'a> {
    src: &'a [u8],
    pos: usize,
    arch: &'a str,
    env: &'a str,
}

impl<'a> CfgParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_ident(&mut self) -> Result<&'a str, ()> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(());
        }
        std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| ())
    }

    fn parse_quoted(&mut self) -> Result<String, ()> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.src.len() {
                    return Err(());
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                out.push(esc as char);
            } else {
                out.push(b as char);
            }
        }
        Err(())
    }

    fn parse_expr(&mut self) -> Result<Tri, ()> {
        let ident = self.parse_ident()?;
        self.skip_ws();
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                match ident {
                    "not" => {
                        let inner = self.parse_expr()?;
                        self.skip_ws();
                        if self.peek() == Some(b',') {
                            self.pos += 1;
                            self.skip_ws();
                        }
                        if self.peek() != Some(b')') {
                            return Err(());
                        }
                        self.pos += 1;
                        Ok(inner.not())
                    }
                    "all" | "any" => {
                        let is_all = ident == "all";
                        let mut acc = if is_all { Tri::True } else { Tri::False };
                        loop {
                            self.skip_ws();
                            if self.peek() == Some(b')') {
                                self.pos += 1;
                                return Ok(acc);
                            }
                            let item = self.parse_expr()?;
                            acc = if is_all { acc.and(item) } else { acc.or(item) };
                            self.skip_ws();
                            match self.peek() {
                                Some(b',') => self.pos += 1,
                                Some(b')') => {
                                    self.pos += 1;
                                    return Ok(acc);
                                }
                                _ => return Err(()),
                            }
                        }
                    }
                    _ => Err(()),
                }
            }
            Some(b'=') => {
                self.pos += 1;
                let value = self.parse_quoted()?;
                Ok(match ident {
                    "target_os" => Tri::from_bool(value == "linux"),
                    "target_family" => Tri::from_bool(value == "unix"),
                    "target_arch" => Tri::from_bool(value == self.arch),
                    "target_pointer_width" => Tri::from_bool(value == "64"),
                    "target_endian" => Tri::from_bool(value == "little"),
                    "target_env" => Tri::from_bool(value == self.env),
                    "target_vendor" => Tri::from_bool(value == "unknown"),
                    _ => Tri::Unknown,
                })
            }
            _ => Ok(match ident {
                "unix" => Tri::True,
                "windows" | "wasm" => Tri::False,
                _ => Tri::Unknown,
            }),
        }
    }
}

// ── Zero-dependency TOML 1.0 production dependency parser ────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
enum TomlTokenKind {
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Eq,
    Dot,
    Comma,
    Newline,
    Bare(String),
    Str(String),
}

#[derive(Clone, Debug)]
struct TomlToken {
    kind: TomlTokenKind,
    line: usize,
}

#[derive(Clone, Debug)]
enum TomlValue {
    Str(String),
    Array(Vec<TomlValue>),
    InlineTable(Vec<(Vec<String>, TomlValue)>),
    Other,
}

fn parse_production_dependencies(src: &str) -> Result<Vec<ProdDepEntry>, String> {
    let tokens = tokenize_toml(src)?;
    let mut parser = TomlParser::new(&tokens);
    parser.parse_manifest()
}

fn tokenize_toml(src: &str) -> Result<Vec<TomlToken>, String> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];

        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            tokens.push(TomlToken {
                kind: TomlTokenKind::Newline,
                line,
            });
            line += 1;
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let single = match b {
            b'[' => Some(TomlTokenKind::LBracket),
            b']' => Some(TomlTokenKind::RBracket),
            b'{' => Some(TomlTokenKind::LBrace),
            b'}' => Some(TomlTokenKind::RBrace),
            b'=' => Some(TomlTokenKind::Eq),
            b'.' => Some(TomlTokenKind::Dot),
            b',' => Some(TomlTokenKind::Comma),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(TomlToken { kind, line });
            i += 1;
            continue;
        }

        if b == b'"' {
            let start_line = line;
            let (text, next_i, next_line) = if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                lex_multiline_basic_string(src, i + 3, line)?
            } else {
                lex_basic_string(src, i + 1, line)?
            };
            tokens.push(TomlToken {
                kind: TomlTokenKind::Str(text),
                line: start_line,
            });
            i = next_i;
            line = next_line;
            continue;
        }

        if b == b'\'' {
            let start_line = line;
            let (text, next_i, next_line) = if bytes.get(i..i + 3) == Some(b"'''") {
                lex_multiline_literal_string(src, i + 3, line)?
            } else {
                lex_literal_string(src, i + 1, line)?
            };
            tokens.push(TomlToken {
                kind: TomlTokenKind::Str(text),
                line: start_line,
            });
            i = next_i;
            line = next_line;
            continue;
        }

        let start = i;
        while i < len
            && !matches!(
                bytes[i],
                b' ' | b'\t'
                    | b'\r'
                    | b'\n'
                    | b'#'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'='
                    | b'.'
                    | b','
            )
        {
            i += 1;
        }
        tokens.push(TomlToken {
            kind: TomlTokenKind::Bare(src[start..i].to_owned()),
            line,
        });
    }

    Ok(tokens)
}

fn decode_toml_escape(src: &str, escape_idx: usize, line: usize) -> Result<(char, usize), String> {
    let bytes = src.as_bytes();
    let Some(&esc) = bytes.get(escape_idx) else {
        return Err(format!("line {line}: unterminated escape in TOML string"));
    };
    match esc {
        b'b' => Ok(('\u{0008}', escape_idx + 1)),
        b't' => Ok(('\t', escape_idx + 1)),
        b'n' => Ok(('\n', escape_idx + 1)),
        b'f' => Ok(('\u{000C}', escape_idx + 1)),
        b'r' => Ok(('\r', escape_idx + 1)),
        b'"' => Ok(('"', escape_idx + 1)),
        b'\\' => Ok(('\\', escape_idx + 1)),
        b'u' => decode_unicode_escape(src, escape_idx + 1, 4, line),
        b'U' => decode_unicode_escape(src, escape_idx + 1, 8, line),
        _ => {
            let ch = src[escape_idx..].chars().next().unwrap_or('?');
            Err(format!("line {line}: invalid TOML escape `\\{ch}`"))
        }
    }
}

fn decode_unicode_escape(
    src: &str,
    hex_start: usize,
    digits: usize,
    line: usize,
) -> Result<(char, usize), String> {
    let hex_end = hex_start + digits;
    let Some(hex) = src.get(hex_start..hex_end) else {
        return Err(format!(
            "line {line}: truncated Unicode escape (expected {digits} hex digits)"
        ));
    };
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "line {line}: invalid hex digits in Unicode escape `{hex}`"
        ));
    }
    let code = u32::from_str_radix(hex, 16)
        .map_err(|_| format!("line {line}: invalid Unicode escape `{hex}`"))?;
    let ch = char::from_u32(code)
        .ok_or_else(|| format!("line {line}: invalid Unicode scalar value `U+{hex}`"))?;
    Ok((ch, hex_end))
}

fn strip_immediate_multiline_newline(bytes: &[u8], i: usize, line: usize) -> (usize, usize) {
    if bytes.get(i..i + 2) == Some(b"\r\n") {
        (i + 2, line + 1)
    } else if bytes.get(i) == Some(&b'\n') {
        (i + 1, line + 1)
    } else {
        (i, line)
    }
}

fn try_skip_line_ending_backslash(
    bytes: &[u8],
    after_backslash: usize,
    mut line: usize,
) -> Option<(usize, usize)> {
    let mut j = after_backslash;
    while matches!(bytes.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    if bytes.get(j..j + 2) == Some(b"\r\n") {
        j += 2;
        line += 1;
    } else if bytes.get(j) == Some(&b'\n') {
        j += 1;
        line += 1;
    } else {
        return None;
    }
    while let Some(&b) = bytes.get(j) {
        match b {
            b' ' | b'\t' | b'\r' => j += 1,
            b'\n' => {
                j += 1;
                line += 1;
            }
            _ => break,
        }
    }
    Some((j, line))
}

fn lex_basic_string(
    src: &str,
    start: usize,
    line: usize,
) -> Result<(String, usize, usize), String> {
    let bytes = src.as_bytes();
    let mut i = start;
    let mut out = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' {
            return Err(format!("line {line}: unterminated basic string"));
        }
        if b == b'\\' {
            let (ch, next_i) = decode_toml_escape(src, i + 1, line)?;
            out.push(ch);
            i = next_i;
            continue;
        }
        if b == b'"' {
            return Ok((out, i + 1, line));
        }
        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    Err(format!("line {line}: unterminated basic string"))
}

fn lex_multiline_basic_string(
    src: &str,
    start: usize,
    line: usize,
) -> Result<(String, usize, usize), String> {
    let bytes = src.as_bytes();
    let start_line = line;
    let (mut i, mut line) = strip_immediate_multiline_newline(bytes, start, line);
    let mut out = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let mut quotes = 0usize;
            while bytes.get(i + quotes) == Some(&b'"') {
                quotes += 1;
            }
            match quotes {
                1 | 2 => {
                    for _ in 0..quotes {
                        out.push('"');
                    }
                    i += quotes;
                    continue;
                }
                3..=5 => {
                    for _ in 0..(quotes - 3) {
                        out.push('"');
                    }
                    return Ok((out, i + quotes, line));
                }
                _ => {
                    return Err(format!(
                        "line {line}: too many consecutive quotes in multiline basic string"
                    ));
                }
            }
        }
        if b == b'\\' {
            if let Some((next_i, next_line)) = try_skip_line_ending_backslash(bytes, i + 1, line) {
                i = next_i;
                line = next_line;
                continue;
            }
            let (ch, next_i) = decode_toml_escape(src, i + 1, line)?;
            out.push(ch);
            i = next_i;
            continue;
        }
        if b == b'\n' {
            line += 1;
            out.push('\n');
            i += 1;
            continue;
        }
        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    Err(format!(
        "line {start_line}: unterminated multiline basic string"
    ))
}

fn lex_literal_string(
    src: &str,
    start: usize,
    line: usize,
) -> Result<(String, usize, usize), String> {
    let bytes = src.as_bytes();
    let mut i = start;

    while i < bytes.len() {
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            return Err(format!("line {line}: unterminated literal string"));
        }
        if bytes[i] == b'\'' {
            return Ok((src[start..i].to_owned(), i + 1, line));
        }
        i += 1;
    }

    Err(format!("line {line}: unterminated literal string"))
}

fn lex_multiline_literal_string(
    src: &str,
    start: usize,
    line: usize,
) -> Result<(String, usize, usize), String> {
    let bytes = src.as_bytes();
    let start_line = line;
    let (mut i, mut line) = strip_immediate_multiline_newline(bytes, start, line);
    let mut out = String::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            let mut quotes = 0usize;
            while bytes.get(i + quotes) == Some(&b'\'') {
                quotes += 1;
            }
            match quotes {
                1 | 2 => {
                    for _ in 0..quotes {
                        out.push('\'');
                    }
                    i += quotes;
                    continue;
                }
                3..=5 => {
                    for _ in 0..(quotes - 3) {
                        out.push('\'');
                    }
                    return Ok((out, i + quotes, line));
                }
                _ => {
                    return Err(format!(
                        "line {line}: too many consecutive apostrophes in multiline literal string"
                    ));
                }
            }
        }
        if b == b'\n' {
            line += 1;
            out.push('\n');
            i += 1;
            continue;
        }
        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    Err(format!(
        "line {start_line}: unterminated multiline literal string"
    ))
}

struct TomlParser<'a> {
    tokens: &'a [TomlToken],
    pos: usize,
}

impl<'a> TomlParser<'a> {
    fn new(tokens: &'a [TomlToken]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&'a TomlToken> {
        self.tokens.get(self.pos)
    }

    fn peek_next(&self) -> Option<&'a TomlToken> {
        self.tokens.get(self.pos + 1)
    }

    fn next(&mut self) -> Option<&'a TomlToken> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek().map(|t| &t.kind), Some(TomlTokenKind::Newline)) {
            self.pos += 1;
        }
    }

    fn skip_to_end_of_line(&mut self) {
        while let Some(tok) = self.peek() {
            if tok.kind == TomlTokenKind::Newline {
                self.pos += 1;
                break;
            }
            self.pos += 1;
        }
    }

    fn parse_manifest(&mut self) -> Result<Vec<ProdDepEntry>, String> {
        // `Some(vec![])` represents the root table; `None` represents an array-of-tables (`[[...]]`).
        let mut current_table_path: Option<Vec<String>> = Some(Vec::new());
        let mut entries: BTreeMap<(String, String), ProdDepEntry> = BTreeMap::new();

        loop {
            self.skip_newlines();
            let Some(tok) = self.peek() else {
                break;
            };

            if tok.kind == TomlTokenKind::LBracket {
                if matches!(
                    self.peek_next().map(|t| &t.kind),
                    Some(TomlTokenKind::LBracket)
                ) {
                    // Array-of-tables (`[[bin]]`, `[[test]]`, etc.) is never a dependency table.
                    self.skip_to_end_of_line();
                    current_table_path = None;
                    continue;
                }

                self.pos += 1; // consume `[`
                let segments = self.parse_dotted_key()?;
                match self.next() {
                    Some(t) if t.kind == TomlTokenKind::RBracket => {}
                    Some(t) => {
                        return Err(format!(
                            "line {}: expected `]` closing table header",
                            t.line
                        ));
                    }
                    None => return Err("unexpected EOF while parsing table header".to_owned()),
                }
                self.skip_to_end_of_line();

                // Register even empty subtables such as `[dependencies.hyper]`.
                register_table_header_dep(&mut entries, &segments);
                current_table_path = Some(segments);
                continue;
            }

            let key_parts = self.parse_dotted_key()?;
            match self.next() {
                Some(t) if t.kind == TomlTokenKind::Eq => {}
                Some(t) => {
                    return Err(format!(
                        "line {}: expected `=` after key `{}`",
                        t.line,
                        key_parts.join(".")
                    ));
                }
                None => return Err("unexpected EOF after key".to_owned()),
            }
            let value = self.parse_value()?;
            self.skip_to_end_of_line();

            if let Some(base_path) = &current_table_path {
                let mut full_path = Vec::with_capacity(base_path.len() + key_parts.len());
                full_path.extend(base_path.iter().cloned());
                full_path.extend(key_parts);
                record_path_value(&mut entries, &full_path, &value);
            }
        }

        Ok(entries.into_values().collect())
    }

    fn parse_key_segment(&mut self) -> Result<String, String> {
        match self.next() {
            Some(TomlToken {
                kind: TomlTokenKind::Bare(text) | TomlTokenKind::Str(text),
                ..
            }) => Ok(text.clone()),
            Some(other) => Err(format!(
                "line {}: expected key segment, found `{:?}`",
                other.line, other.kind
            )),
            None => Err("unexpected EOF while parsing key".to_owned()),
        }
    }

    fn parse_dotted_key(&mut self) -> Result<Vec<String>, String> {
        let mut parts = vec![self.parse_key_segment()?];
        while matches!(self.peek().map(|t| &t.kind), Some(TomlTokenKind::Dot)) {
            self.pos += 1;
            parts.push(self.parse_key_segment()?);
        }
        Ok(parts)
    }

    fn parse_value(&mut self) -> Result<TomlValue, String> {
        let Some(tok) = self.next() else {
            return Err("unexpected EOF while parsing TOML value".to_owned());
        };
        match &tok.kind {
            TomlTokenKind::Str(s) => Ok(TomlValue::Str(s.clone())),
            TomlTokenKind::LBracket => self.parse_array(tok.line),
            TomlTokenKind::LBrace => self.parse_inline_table(tok.line),
            TomlTokenKind::Bare(_) => {
                // Consume fractional/scalar continuations such as `1.0`.
                while matches!(self.peek().map(|t| &t.kind), Some(TomlTokenKind::Dot)) {
                    self.pos += 1;
                    if matches!(self.peek().map(|t| &t.kind), Some(TomlTokenKind::Bare(_))) {
                        self.pos += 1;
                    }
                }
                Ok(TomlValue::Other)
            }
            other => Err(format!(
                "line {}: unexpected token `{other:?}` while parsing TOML value",
                tok.line
            )),
        }
    }

    fn parse_array(&mut self, open_line: usize) -> Result<TomlValue, String> {
        let mut items = Vec::new();
        loop {
            self.skip_newlines();
            let Some(tok) = self.peek() else {
                return Err(format!("line {open_line}: unterminated TOML array"));
            };
            if tok.kind == TomlTokenKind::RBracket {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_newlines();
            match self.peek().map(|t| &t.kind) {
                Some(TomlTokenKind::Comma) => {
                    self.pos += 1;
                }
                Some(TomlTokenKind::RBracket) => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                Some(other) => {
                    let line = self.peek().map_or(open_line, |t| t.line);
                    return Err(format!(
                        "line {line}: expected `,` or `]` in TOML array, found `{other:?}`"
                    ));
                }
                None => return Err(format!("line {open_line}: unterminated TOML array")),
            }
        }
    }

    fn parse_inline_table(&mut self, open_line: usize) -> Result<TomlValue, String> {
        let mut pairs = Vec::new();
        loop {
            self.skip_newlines();
            let Some(tok) = self.peek() else {
                return Err(format!("line {open_line}: unterminated TOML inline table"));
            };
            if tok.kind == TomlTokenKind::RBrace {
                self.pos += 1;
                return Ok(TomlValue::InlineTable(pairs));
            }
            let key = self.parse_dotted_key()?;
            match self.next() {
                Some(t) if t.kind == TomlTokenKind::Eq => {}
                Some(t) => {
                    return Err(format!(
                        "line {}: expected `=` in TOML inline table",
                        t.line
                    ));
                }
                None => return Err(format!("line {open_line}: unterminated TOML inline table")),
            }
            let val = self.parse_value()?;
            pairs.push((key, val));
            self.skip_newlines();
            match self.peek().map(|t| &t.kind) {
                Some(TomlTokenKind::Comma) => {
                    self.pos += 1;
                }
                Some(TomlTokenKind::RBrace) => {
                    self.pos += 1;
                    return Ok(TomlValue::InlineTable(pairs));
                }
                Some(other) => {
                    let line = self.peek().map_or(open_line, |t| t.line);
                    return Err(format!(
                        "line {line}: expected `,` or `}}` in TOML inline table, found `{other:?}`"
                    ));
                }
                None => return Err(format!("line {open_line}: unterminated TOML inline table")),
            }
        }
    }
}

fn match_prod_dep_path(path: &[String]) -> Option<(String, Option<String>, &str, &[String])> {
    match path {
        [first, dep, rest @ ..] if first == "dependencies" => {
            Some(("[dependencies]".to_owned(), None, dep.as_str(), rest))
        }
        [first, cfg, third, dep, rest @ ..] if first == "target" && third == "dependencies" => {
            Some((
                format!("[target.'{cfg}'.dependencies]"),
                Some(cfg.clone()),
                dep.as_str(),
                rest,
            ))
        }
        _ => None,
    }
}

fn register_table_header_dep(
    entries: &mut BTreeMap<(String, String), ProdDepEntry>,
    segments: &[String],
) {
    if let Some((section, target_cfg, dep, _rest)) = match_prod_dep_path(segments) {
        entries
            .entry((section.clone(), dep.to_owned()))
            .or_insert_with(|| ProdDepEntry {
                section,
                target_cfg,
                key: dep.to_owned(),
                package: None,
                features: BTreeSet::new(),
            });
    }
}

fn record_path_value(
    entries: &mut BTreeMap<(String, String), ProdDepEntry>,
    path: &[String],
    value: &TomlValue,
) {
    if let Some((section, target_cfg, dep, field_path)) = match_prod_dep_path(path) {
        let entry = entries
            .entry((section.clone(), dep.to_owned()))
            .or_insert_with(|| ProdDepEntry {
                section,
                target_cfg,
                key: dep.to_owned(),
                package: None,
                features: BTreeSet::new(),
            });
        if !field_path.is_empty() {
            apply_dep_field(entry, field_path, value);
        }
    }

    if let TomlValue::InlineTable(pairs) = value {
        for (subkey, subval) in pairs {
            let mut child_path = Vec::with_capacity(path.len() + subkey.len());
            child_path.extend(path.iter().cloned());
            child_path.extend(subkey.iter().cloned());
            record_path_value(entries, &child_path, subval);
        }
    }
}

fn apply_dep_field(entry: &mut ProdDepEntry, field_path: &[String], value: &TomlValue) {
    match field_path {
        [field] if field == "package" => {
            if let TomlValue::Str(pkg) = value {
                entry.package = Some(pkg.clone());
            }
        }
        [field] if field == "features" => {
            if let TomlValue::Array(items) = value {
                for item in items {
                    if let TomlValue::Str(feat) = item {
                        entry.features.insert(feat.clone());
                    }
                }
            }
        }
        _ => {}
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
            "aioduct-xtask-dep-boundaries-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(CRATES_DIR_REL)).unwrap();
        dir
    }

    fn write_manifest(root: &Path, crate_name: &str, content: &str) {
        let dir = root.join(CRATES_DIR_REL).join(crate_name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Cargo.toml"), content).unwrap();
    }

    fn write_valid_workspace(root: &Path) {
        write_manifest(
            root,
            "aioduct",
            r#"
[package]
name = "aioduct"

[dependencies]
hyper = { workspace = true, features = ["client", "http1"] }

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
compio-buf = { workspace = true, features = ["bytes"], optional = true }
compio-driver = { workspace = true, features = ["io-uring", "polling"], optional = true }
"#,
        );
        write_manifest(
            root,
            "aioduct-dpdk-net",
            r#"
[package]
name = "aioduct-dpdk-net"

[dependencies]
hyper.workspace = true
"#,
        );
        write_manifest(
            root,
            "aioduct-dpdk",
            r#"
[package]
name = "aioduct-dpdk"

[dependencies]
hyper.workspace = true
"#,
        );
        write_manifest(
            root,
            "aioduct-test-server",
            r#"
[package]
name = "aioduct-test-server"

[dependencies]
hyper = { workspace = true, features = ["server"] }
"#,
        );
        write_manifest(
            root,
            "aioduct-test-support",
            r#"
[package]
name = "aioduct-test-support"

[dependencies]
hyper = { workspace = true, features = ["server"] }
"#,
        );
        write_manifest(
            root,
            "aioduct-bench",
            r#"
[package]
name = "aioduct-bench"

[dependencies]
hyper = { workspace = true, features = ["server"] }
hyper-util = "0.1"
"#,
        );
        write_manifest(
            root,
            "aioduct-cli",
            r#"
[package]
name = "aioduct-cli"

[dependencies]
http.workspace = true

[dev-dependencies]
hyper = "1"
hyper-util = "0.1"

[build-dependencies]
hyper = "1"
"#,
        );
    }

    #[test]
    fn real_repository_passes_dep_boundaries() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives directly under the workspace root");
        let summary = check_repo_dep_boundaries(repo_root)
            .expect("real workspace must pass dependency boundary checks");
        assert!(summary.manifests_checked >= 6);
    }

    #[test]
    fn valid_synthetic_workspace_passes_and_ignores_dev_and_build_deps() {
        let root = temp_repo_root("valid");
        write_valid_workspace(&root);

        let summary = check_repo_dep_boundaries(&root).unwrap();
        assert_eq!(summary.manifests_checked, 7);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_missing_compio_driver_or_buf_features_including_commented_out() {
        let root = temp_repo_root("compio-missing");
        write_valid_workspace(&root);
        write_manifest(
            &root,
            "aioduct",
            r#"
[package]
name = "aioduct"

[dependencies]
hyper = "1"

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
# compio-buf = { workspace = true, features = ["bytes"] }
compio-buf = { workspace = true, optional = true }
compio-driver = { workspace = true, features = [
    # "io-uring",
    "polling",
], optional = true }
"#,
        );

        let err = check_repo_dep_boundaries(&root).unwrap_err();
        assert!(err.contains("compio-driver"), "{err}");
        assert!(err.contains("io-uring"), "{err}");
        assert!(err.contains("compio-buf"), "{err}");
        assert!(err.contains("bytes"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_missing_polling_feature_on_compio_driver() {
        let root = temp_repo_root("compio-no-polling");
        write_valid_workspace(&root);
        write_manifest(
            &root,
            "aioduct",
            r#"
[package]
name = "aioduct"

[dependencies]
hyper = "1"
compio-buf = { workspace = true, features = ["bytes"] }
compio-driver = { workspace = true, features = ["io-uring"] }
"#,
        );

        let err = check_repo_dep_boundaries(&root).unwrap_err();
        assert!(err.contains("compio-driver"), "{err}");
        assert!(err.contains("polling"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_compio_driver_scoped_only_to_non_linux_target() {
        let root = temp_repo_root("compio-non-linux-only");
        write_valid_workspace(&root);
        write_manifest(
            &root,
            "aioduct",
            r#"
[package]
name = "aioduct"

[dependencies]
hyper = "1"

[target.'cfg(target_os = "macos")'.dependencies]
compio-buf = { workspace = true, features = ["bytes"] }
compio-driver = { workspace = true, features = ["io-uring", "polling"] }
"#,
        );

        let err = check_repo_dep_boundaries(&root).unwrap_err();
        assert!(
            err.contains("Linux-applicable target dependency section")
                && err.contains("compio-driver"),
            "{err}"
        );

        // Also reject `all(unix, not(target_os = "linux"))`, env-narrowed
        // `not(target_env = "gnu")`, and negated unknown predicates like `not(debug_assertions)`.
        for rejected_cfg in [
            r#"cfg(all(unix, not(target_os = "linux")))"#,
            r#"cfg(not(target_env = "gnu"))"#,
            r#"cfg(not(debug_assertions))"#,
        ] {
            write_manifest(
                &root,
                "aioduct",
                &format!(
                    r#"
[package]
name = "aioduct"

[dependencies]
hyper = "1"

[target.'{rejected_cfg}'.dependencies]
compio-buf = {{ workspace = true, features = ["bytes"] }}
compio-driver = {{ workspace = true, features = ["io-uring", "polling"] }}
"#
                ),
            );
            let err = check_repo_dep_boundaries(&root)
                .expect_err(&format!("expected `{rejected_cfg}` to be rejected"));
            assert!(
                err.contains("Linux-applicable target dependency section")
                    && err.contains("compio-driver"),
                "unexpected error for `{rejected_cfg}`:\n{err}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn accepts_subtable_and_dotted_compio_dependency_syntax() {
        let root = temp_repo_root("compio-subtable");
        write_valid_workspace(&root);
        write_manifest(
            &root,
            "aioduct",
            r#"
[package]
name = "aioduct"

[dependencies.hyper]
workspace = true

[target.'cfg(not(target_arch = "wasm32"))'.dependencies.compio-driver]
workspace = true
features = [
    "io-uring",
    "polling",
]

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
compio-buf.workspace = true
compio-buf.features = ["bytes"]
"#,
        );

        check_repo_dep_boundaries(&root).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_unlisted_crate_and_renamed_hyper_or_hyper_util_in_prod_deps() {
        let root = temp_repo_root("forbidden-hyper");
        write_valid_workspace(&root);
        write_manifest(
            &root,
            "aioduct-cli",
            r#"
[package]
name = "aioduct-cli"

[dependencies]
h1 = { package = "hyper", version = "1" }

[target.'cfg(unix)'.dependencies]
hyper-util = "0.1"
"#,
        );
        write_manifest(
            &root,
            "aioduct",
            r#"
[package]
name = "aioduct"

[dependencies]
hyper = "1"
hyper-util = "0.1"

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
compio-buf = { workspace = true, features = ["bytes"] }
compio-driver = { workspace = true, features = ["io-uring", "polling"] }
"#,
        );

        let err = check_repo_dep_boundaries(&root).unwrap_err();
        assert!(
            err.contains("crates/aioduct-cli/Cargo.toml") && err.contains("`hyper` (key `h1`)"),
            "{err}"
        );
        assert!(
            err.contains("crates/aioduct-cli/Cargo.toml") && err.contains("`hyper-util`"),
            "{err}"
        );
        assert!(
            err.contains("crates/aioduct/Cargo.toml") && err.contains("`hyper-util`"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn catches_root_target_and_inline_table_dependency_bypasses() {
        let bypass_cases: &[(&str, &str, &str)] = &[
            (
                "root dotted dependencies.hyper",
                r#"
dependencies.hyper = "1"
[package]
name = "aioduct-cli"
"#,
                "`hyper`",
            ),
            (
                "root inline table dependencies = { hyper = ... }",
                r#"
dependencies = { hyper = { version = "1" } }
[package]
name = "aioduct-cli"
"#,
                "`hyper`",
            ),
            (
                "root dotted target.'cfg(unix)'.dependencies.hyper",
                r#"
target.'cfg(unix)'.dependencies.hyper = "1"
[package]
name = "aioduct-cli"
"#,
                "`hyper`",
            ),
            (
                "[target.'cfg(unix)'] with dotted dependencies.hyper",
                r#"
[package]
name = "aioduct-cli"
[target.'cfg(unix)']
dependencies.hyper = "1"
"#,
                "`hyper`",
            ),
            (
                "[target.'cfg(unix)'] with inline table renamed package",
                r#"
[package]
name = "aioduct-cli"
[target.'cfg(unix)']
dependencies = { sneaky = { package = "hyper", version = "1" } }
"#,
                "`hyper` (key `sneaky`)",
            ),
            (
                "[target] with dotted 'cfg(unix)'.dependencies.hyper-util",
                r#"
[package]
name = "aioduct-cli"
[target]
'cfg(unix)'.dependencies.hyper-util = "0.1"
"#,
                "`hyper-util`",
            ),
        ];

        for &(label, manifest, expected_substr) in bypass_cases {
            let root = temp_repo_root("table-bypass");
            write_valid_workspace(&root);
            write_manifest(&root, "aioduct-cli", manifest);

            let err = check_repo_dep_boundaries(&root)
                .expect_err(&format!("bypass `{label}` must be caught"));
            assert!(
                err.contains("crates/aioduct-cli/Cargo.toml") && err.contains(expected_substr),
                "bypass `{label}` produced unexpected error:\n{err}"
            );

            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn catches_toml_string_escape_multiline_and_quote_closer_bypasses() {
        let lexer_cases: &[(&str, &str)] = &[
            (
                "unicode \\uXXXX escape in basic string",
                r#"
[package]
name = "aioduct-cli"
[dependencies]
alias = { package = "\u0068yper", version = "1" }
"#,
            ),
            (
                "unicode \\UXXXXXXXX escape in basic string",
                r#"
[package]
name = "aioduct-cli"
[dependencies]
alias = { package = "\U00000068yper", version = "1" }
"#,
            ),
            (
                "multiline basic string with immediate post-opener newline",
                "[package]\nname = \"aioduct-cli\"\n[dependencies]\nalias = { package = \"\"\"\nhyper\"\"\", version = \"1\" }\n",
            ),
            (
                "multiline literal string with immediate post-opener newline",
                "[package]\nname = \"aioduct-cli\"\n[dependencies]\nalias = { package = '''\nhyper''', version = \"1\" }\n",
            ),
            (
                "multiline basic string with line-ending backslash trimming",
                "[package]\nname = \"aioduct-cli\"\n[dependencies]\nalias = { package = \"\"\"hy\\   \n  \t per\"\"\", version = \"1\" }\n",
            ),
        ];

        for &(label, manifest) in lexer_cases {
            let root = temp_repo_root("toml-string-bypass");
            write_valid_workspace(&root);
            write_manifest(&root, "aioduct-cli", manifest);

            let err = check_repo_dep_boundaries(&root)
                .expect_err(&format!("TOML string bypass `{label}` must be caught"));
            assert!(
                err.contains("crates/aioduct-cli/Cargo.toml") && err.contains("`hyper`"),
                "TOML string bypass `{label}` produced unexpected error:\n{err}"
            );

            let _ = fs::remove_dir_all(&root);
        }

        // Verify 4- and 5-quote closers and standard TOML escapes lex accurately.
        let tokens = tokenize_toml(
            "a = \"\"\"one\"\"\"\"\nb = \"\"\"two\"\"\"\"\"\nc = '''three''''\nd = '''four'''''\ne = \"\\b\\t\\n\\f\\r\\\"\\\\\"\n",
        )
        .unwrap();
        let strings: Vec<&str> = tokens
            .iter()
            .filter_map(|t| match &t.kind {
                TomlTokenKind::Str(s) => Some(s.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            strings,
            vec![
                "one\"",
                "two\"\"",
                "three'",
                "four''",
                "\u{0008}\t\n\u{000C}\r\"\\"
            ]
        );
    }

    #[test]
    fn ratchet_fails_when_migrating_crate_drops_hyper_dependency() {
        let root = temp_repo_root("ratchet");
        write_valid_workspace(&root);
        write_manifest(
            &root,
            "aioduct-dpdk-net",
            r#"
[package]
name = "aioduct-dpdk-net"

[dependencies]
# hyper.workspace = true
http.workspace = true

[dev-dependencies]
hyper = { workspace = true, features = ["server"] }
"#,
        );

        let err = check_repo_dep_boundaries(&root).unwrap_err();
        assert!(
            err.contains("stale migrating allowlist entry")
                && err.contains("crates/aioduct-dpdk-net/Cargo.toml")
                && err.contains("MIGRATING_HYPER_ALLOWLIST"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ignores_target_dev_and_build_deps_and_rejects_absent_compio_entries() {
        let root = temp_repo_root("target-dev-and-absent-compio");
        write_valid_workspace(&root);
        write_manifest(
            &root,
            "aioduct-cli",
            r#"
[package]
name = "aioduct-cli"

[dependencies]
http.workspace = true

[target.'cfg(not(target_arch = "wasm32"))'.dev-dependencies]
hyper = { workspace = true, features = ["server"] }
hyper-util = "0.1"

[target.'cfg(unix)'.build-dependencies]
hyper = "1"
"#,
        );
        check_repo_dep_boundaries(&root).unwrap();

        write_manifest(
            &root,
            "aioduct",
            r#"
[package]
name = "aioduct"

[dependencies]
hyper = "1"
"#,
        );
        let err = check_repo_dep_boundaries(&root).unwrap_err();
        assert!(err.contains("must declare `compio-driver`"), "{err}");
        assert!(err.contains("must declare `compio-buf`"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }
}
