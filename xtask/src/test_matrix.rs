use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::Deserialize;

const DEFAULT_PACKAGE: &str = "aioduct";
const DEFAULT_REQUIRED_SUITES: &[&str] = &[
    "basic_requests",
    "cache",
    "conn_lifecycle",
    "decompression",
    "forwarding",
    "headers",
    "http1",
    "observability",
    "protocol_semantics",
    "proxy",
    "redirects",
    "retry",
    "streaming",
    "timeouts",
    "transport",
];
const CONTRACT_SEGMENT: &str = "contract";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Runtime {
    Tokio,
    Smol,
    Compio,
}

impl Runtime {
    const ALL: [Self; 3] = [Self::Tokio, Self::Smol, Self::Compio];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Tokio => "tokio",
            Self::Smol => "smol",
            Self::Compio => "compio",
        }
    }

    fn parse(segment: &str) -> Option<Self> {
        match segment {
            "tokio" => Some(Self::Tokio),
            "smol" => Some(Self::Smol),
            "compio" => Some(Self::Compio),
            _ => None,
        }
    }
}

impl fmt::Display for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Capability {
    Core,
    Tls,
    Blocking,
    Http3,
    Dns,
    Dnssec,
    DnssecTls,
    DnsTls,
    DnsHttp3,
    Dot,
    Doh,
    Doh3,
    Doq,
    Json,
    Gzip,
    Brotli,
    Zstd,
    Deflate,
    Tower,
    Wasmtime,
}

impl Capability {
    const ALL: [Self; 20] = [
        Self::Core,
        Self::Tls,
        Self::Blocking,
        Self::Http3,
        Self::Dns,
        Self::Dnssec,
        Self::DnssecTls,
        Self::DnsTls,
        Self::DnsHttp3,
        Self::Dot,
        Self::Doh,
        Self::Doh3,
        Self::Doq,
        Self::Json,
        Self::Gzip,
        Self::Brotli,
        Self::Zstd,
        Self::Deflate,
        Self::Tower,
        Self::Wasmtime,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Tls => "tls",
            Self::Blocking => "blocking",
            Self::Http3 => "http3",
            Self::Dns => "dns",
            Self::Dnssec => "dnssec",
            Self::DnssecTls => "dnssec_tls",
            Self::DnsTls => "dns_tls",
            Self::DnsHttp3 => "dns_http3",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doh3 => "doh3",
            Self::Doq => "doq",
            Self::Json => "json",
            Self::Gzip => "gzip",
            Self::Brotli => "brotli",
            Self::Zstd => "zstd",
            Self::Deflate => "deflate",
            Self::Tower => "tower",
            Self::Wasmtime => "wasmtime",
        }
    }

    fn parse(segment: &str) -> Option<Self> {
        match segment {
            "core" => Some(Self::Core),
            "tls" => Some(Self::Tls),
            "blocking" => Some(Self::Blocking),
            "http3" => Some(Self::Http3),
            "dns" => Some(Self::Dns),
            "dnssec" => Some(Self::Dnssec),
            "dnssec_tls" => Some(Self::DnssecTls),
            "dns_tls" => Some(Self::DnsTls),
            "dns_http3" => Some(Self::DnsHttp3),
            "dot" => Some(Self::Dot),
            "doh" => Some(Self::Doh),
            "doh3" => Some(Self::Doh3),
            "doq" => Some(Self::Doq),
            "json" => Some(Self::Json),
            "gzip" => Some(Self::Gzip),
            "brotli" => Some(Self::Brotli),
            "zstd" => Some(Self::Zstd),
            "deflate" => Some(Self::Deflate),
            "tower" => Some(Self::Tower),
            "wasmtime" => Some(Self::Wasmtime),
            _ => None,
        }
    }

    const fn required_features(self) -> &'static [&'static str] {
        match self {
            Self::Core => &[],
            Self::Tls => &["rustls"],
            Self::Blocking => &["blocking"],
            Self::Http3 => &["http3", "rustls"],
            Self::Dns => &["dns"],
            Self::Dnssec => &["dnssec"],
            Self::DnssecTls => &["dnssec", "rustls"],
            Self::DnsTls => &["dns", "rustls"],
            Self::DnsHttp3 => &["dns", "http3", "rustls"],
            Self::Dot => &["dot"],
            Self::Doh => &["doh"],
            Self::Doh3 => &["doh3"],
            Self::Doq => &["doq"],
            Self::Json => &["json"],
            Self::Gzip => &["gzip"],
            Self::Brotli => &["brotli"],
            Self::Zstd => &["zstd"],
            Self::Deflate => &["deflate"],
            Self::Tower => &["tower"],
            Self::Wasmtime => &["wasmtime"],
        }
    }

    fn is_enabled(self, features: &BTreeSet<String>) -> bool {
        self.required_features()
            .iter()
            .all(|required| features.contains(*required))
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct NextestList {
    #[serde(rename = "rust-suites", default)]
    rust_suites: BTreeMap<String, NextestSuite>,
}

#[derive(Debug, Deserialize)]
struct NextestSuite {
    #[serde(default)]
    testcases: BTreeMap<String, NextestTestcase>,
}

#[derive(Debug, Deserialize)]
struct NextestTestcase {
    #[serde(default)]
    ignored: bool,
    #[serde(rename = "filter-match")]
    filter_match: FilterMatch,
}

#[derive(Debug, Deserialize)]
struct FilterMatch {
    status: String,
}

#[derive(Debug, PartialEq, Eq)]
struct ContractTestPath {
    scope: String,
    runtime: Runtime,
    capability: Capability,
    scenario: String,
}

#[derive(Debug)]
struct CheckConfig {
    package: String,
    features: BTreeSet<String>,
    required_suites: Vec<String>,
}

impl CheckConfig {
    fn enabled_runtimes(&self) -> Vec<Runtime> {
        Runtime::ALL
            .into_iter()
            .filter(|rt| self.features.contains(rt.as_str()))
            .collect()
    }

    fn suite_key(&self, binary: &str) -> String {
        format!("{}::{binary}", self.package)
    }

    fn belongs_to_package(&self, suite_key: &str) -> bool {
        suite_key == self.package
            || suite_key
                .strip_prefix(&self.package)
                .is_some_and(|rest| rest.starts_with("::"))
    }

    fn is_bundled_binary(&self, suite_key: &str) -> bool {
        suite_key
            .strip_prefix(&self.package)
            .and_then(|rest| rest.strip_prefix("::"))
            .is_some_and(|bin| bin == "integration" || bin.starts_with("integration_"))
    }
}

type GroupKey = (String, String, Capability);

#[derive(Debug, Default)]
struct ContractIndex {
    groups: BTreeMap<GroupKey, BTreeMap<Runtime, BTreeSet<String>>>,
    total_contract_tests: usize,
}

impl ContractIndex {
    fn insert(&mut self, suite: &str, path: ContractTestPath) {
        self.total_contract_tests += 1;
        self.groups
            .entry((suite.to_owned(), path.scope, path.capability))
            .or_default()
            .entry(path.runtime)
            .or_default()
            .insert(path.scenario);
    }

    fn count_for(&self, suite: &str, runtime: Runtime, capability: Capability) -> usize {
        self.groups
            .iter()
            .filter(|((group_suite, _, group_cap), _)| {
                group_suite == suite && *group_cap == capability
            })
            .filter_map(|(_, by_runtime)| by_runtime.get(&runtime))
            .map(BTreeSet::len)
            .sum()
    }

    fn count_capability(&self, runtime: Runtime, capability: Capability) -> usize {
        self.groups
            .iter()
            .filter(|((_, _, group_cap), _)| *group_cap == capability)
            .filter_map(|(_, by_runtime)| by_runtime.get(&runtime))
            .map(BTreeSet::len)
            .sum()
    }
}

struct CliArgs {
    package: String,
    features_csv: String,
    json_path: Option<PathBuf>,
    write_json_path: Option<PathBuf>,
    baseline_features_csv: Option<String>,
    baseline_json_path: Option<PathBuf>,
    required_suites: Vec<String>,
    show_help: bool,
}

pub(crate) fn run(args: impl Iterator<Item = String>) -> Result<(), String> {
    let cli = parse_cli(args)?;
    if cli.show_help {
        print_help();
        return Ok(());
    }

    let required_suites = if cli.required_suites.is_empty() {
        DEFAULT_REQUIRED_SUITES
            .iter()
            .map(|suite| (*suite).to_owned())
            .collect()
    } else {
        cli.required_suites
    };

    let config = CheckConfig {
        package: cli.package.clone(),
        features: resolve_features(&cli.features_csv),
        required_suites: required_suites.clone(),
    };

    let raw_json =
        load_or_collect_nextest_json(&config.package, &cli.features_csv, cli.json_path.as_deref())?;
    if let Some(output_path) = cli.write_json_path.as_deref() {
        write_json_file(output_path, &raw_json)?;
    }

    let list: NextestList = serde_json::from_str(&raw_json)
        .map_err(|err| format!("failed to parse nextest discovery JSON: {err}"))?;
    let (index, summary) = verify_matrix(&list, &config).map_err(format_violations)?;

    if let Some(baseline_features_csv) = cli.baseline_features_csv.as_deref() {
        let baseline_config = CheckConfig {
            package: cli.package,
            features: resolve_features(baseline_features_csv),
            required_suites,
        };
        let baseline_raw = load_or_collect_nextest_json(
            &baseline_config.package,
            baseline_features_csv,
            cli.baseline_json_path.as_deref(),
        )?;
        let baseline_list: NextestList = serde_json::from_str(&baseline_raw)
            .map_err(|err| format!("failed to parse baseline nextest discovery JSON: {err}"))?;
        let (baseline_index, _) =
            verify_matrix(&baseline_list, &baseline_config).map_err(|problems| {
                format!(
                    "baseline matrix validation failed:\n{}",
                    format_violations(problems)
                )
            })?;
        let compared = verify_against_baseline(&index, &config, &baseline_index, &baseline_config)
            .map_err(format_violations)?;
        println!(
            "verified {} contract tests across [{}] ({} groups) and matched {} baseline groups",
            summary.total_contract_tests,
            join_runtimes(&summary.runtimes),
            summary.groups,
            compared
        );
    } else {
        println!(
            "verified {} contract tests across [{}] ({} groups)",
            summary.total_contract_tests,
            join_runtimes(&summary.runtimes),
            summary.groups
        );
    }

    Ok(())
}

fn parse_cli(mut args: impl Iterator<Item = String>) -> Result<CliArgs, String> {
    let mut package = DEFAULT_PACKAGE.to_owned();
    let mut features_csv = None;
    let mut json_path = None;
    let mut write_json_path = None;
    let mut baseline_features_csv = None;
    let mut baseline_json_path = None;
    let mut required_suites = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CliArgs {
                    package,
                    features_csv: String::new(),
                    json_path: None,
                    write_json_path: None,
                    baseline_features_csv: None,
                    baseline_json_path: None,
                    required_suites,
                    show_help: true,
                });
            }
            "--package" | "-p" => {
                package = next_value(&mut args, &arg)?;
            }
            "--features" => {
                features_csv = Some(next_value(&mut args, &arg)?);
            }
            "--json" => {
                json_path = Some(PathBuf::from(next_value(&mut args, &arg)?));
            }
            "--write-json" => {
                write_json_path = Some(PathBuf::from(next_value(&mut args, &arg)?));
            }
            "--baseline-features" => {
                baseline_features_csv = Some(next_value(&mut args, &arg)?);
            }
            "--baseline-json" => {
                baseline_json_path = Some(PathBuf::from(next_value(&mut args, &arg)?));
            }
            "--require-suite" => {
                required_suites.push(next_value(&mut args, &arg)?);
            }
            other => {
                return Err(format!(
                    "unknown argument `{other}` (run `--help` for usage)"
                ));
            }
        }
    }

    let Some(features_csv) = features_csv else {
        return Err("missing required `--features <csv>` argument".to_owned());
    };
    if baseline_json_path.is_some() && baseline_features_csv.is_none() {
        return Err("`--baseline-json` requires `--baseline-features <csv>`".to_owned());
    }

    Ok(CliArgs {
        package,
        features_csv,
        json_path,
        write_json_path,
        baseline_features_csv,
        baseline_json_path,
        required_suites,
        show_help: false,
    })
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("flag `{flag}` requires a non-empty value"))
}

fn print_help() {
    eprintln!(
        "\
Usage: cargo xtask check-test-matrix --features <CSV> [OPTIONS]

Verify multi-runtime contract test topology, cross-runtime symmetry, and
isolated-runtime discovery invariants from `cargo nextest list` JSON.

Options:
  -p, --package <NAME>             Cargo package to inspect (default: aioduct)
      --features <CSV>             Comma-separated feature set under inspection
      --json <PATH>                Read `cargo nextest list` JSON from file instead of running cargo
      --write-json <PATH>          Write collected `cargo nextest list` JSON to file
      --baseline-features <CSV>    Compare enabled runtime/capability groups against a baseline feature set
      --baseline-json <PATH>       Read baseline `cargo nextest list` JSON from file
      --require-suite <BINARY>     Require core contract tests in this suite (repeatable)
  -h, --help                       Show this help message"
    );
}

fn load_or_collect_nextest_json(
    package: &str,
    features_csv: &str,
    json_path: Option<&Path>,
) -> Result<String, String> {
    if let Some(path) = json_path {
        return fs::read_to_string(path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()));
    }

    let output = crate::clean_cargo_command()
        .args([
            "nextest",
            "list",
            "-p",
            package,
            "--features",
            features_csv,
            "--message-format",
            "json",
        ])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|err| format!("failed to run `cargo nextest list`: {err}"))?;

    if !output.status.success() {
        return Err(format!(
            "`cargo nextest list -p {package} --features {features_csv}` exited with {}",
            output.status
        ));
    }

    String::from_utf8(output.stdout)
        .map_err(|err| format!("`cargo nextest list` emitted non-UTF-8 JSON: {err}"))
}

fn write_json_file(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory `{}`: {err}", parent.display()))?;
    }
    fs::write(path, content).map_err(|err| format!("failed to write `{}`: {err}", path.display()))
}

/// Resolves the requested feature string together with aioduct's feature implications.
pub(crate) fn resolve_features(csv: &str) -> BTreeSet<String> {
    let mut features: BTreeSet<String> = csv
        .split(|ch: char| ch == ',' || ch.is_whitespace())
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect();

    if features.contains("doh")
        || features.contains("doh3")
        || features.contains("dot")
        || features.contains("doq")
    {
        features.insert("dns".to_owned());
        features.insert("rustls".to_owned());
    }
    if features.contains("dnssec") {
        features.insert("dns".to_owned());
    }
    if features.contains("rustls-native-roots") {
        features.insert("rustls".to_owned());
    }

    features
}

fn parse_contract_path(test_name: &str) -> Result<Option<ContractTestPath>, String> {
    let segments: Vec<&str> = test_name.split("::").collect();
    let mut contract_indices = segments
        .iter()
        .enumerate()
        .filter_map(|(index, segment)| (*segment == CONTRACT_SEGMENT).then_some(index));

    let Some(contract_idx) = contract_indices.next() else {
        return Ok(None);
    };
    if contract_indices.next().is_some() {
        return Err(format!(
            "duplicate `{CONTRACT_SEGMENT}` segment in `{test_name}`"
        ));
    }

    let tail = &segments[contract_idx + 1..];
    if tail.len() < 3 {
        return Err(format!(
            "malformed contract test path `{test_name}`: expected `[<scope>::]contract::<runtime>::<capability>::<scenario>`"
        ));
    }

    let Some(runtime) = Runtime::parse(tail[0]) else {
        return Err(format!(
            "unknown runtime `{}` in contract test path `{test_name}` (expected `tokio`, `smol`, or `compio`)",
            tail[0]
        ));
    };
    let Some(capability) = Capability::parse(tail[1]) else {
        return Err(format!(
            "unknown capability `{}` in contract test path `{test_name}`",
            tail[1]
        ));
    };

    let scope = segments[..contract_idx].join("::");
    let scenario = tail[2..].join("::");
    if scenario.is_empty() {
        return Err(format!(
            "empty scenario name in contract test path `{test_name}`"
        ));
    }

    Ok(Some(ContractTestPath {
        scope,
        runtime,
        capability,
        scenario,
    }))
}

#[derive(Debug)]
struct MatrixSummary {
    runtimes: Vec<Runtime>,
    groups: usize,
    total_contract_tests: usize,
}

fn verify_matrix(
    list: &NextestList,
    config: &CheckConfig,
) -> Result<(ContractIndex, MatrixSummary), Vec<String>> {
    let mut violations = Vec::new();
    let enabled_runtimes = config.enabled_runtimes();
    if enabled_runtimes.is_empty() {
        violations.push(
            "feature set must enable at least one native runtime (`tokio`, `smol`, or `compio`)"
                .to_owned(),
        );
        return Err(violations);
    }

    let mut index = ContractIndex::default();
    let mut discovered_suites: BTreeSet<String> = BTreeSet::new();
    let mut runnable_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (suite_key, suite) in &list.rust_suites {
        if !config.belongs_to_package(suite_key) {
            continue;
        }
        let bundled = config.is_bundled_binary(suite_key);
        if !bundled {
            discovered_suites.insert(suite_key.clone());
        }
        for (test_name, testcase) in &suite.testcases {
            let (logical_suite_key, scoped_test_name) = if bundled {
                match test_name.split_once("::") {
                    Some((CONTRACT_SEGMENT, _)) => {
                        violations.push(format!(
                            "{suite_key}: contract test `{test_name}` must live inside a top-level suite module"
                        ));
                        continue;
                    }
                    Some((module_suite, rest)) => (config.suite_key(module_suite), rest),
                    None => (suite_key.clone(), test_name.as_str()),
                }
            } else {
                (suite_key.clone(), test_name.as_str())
            };

            discovered_suites.insert(logical_suite_key.clone());
            if !testcase.ignored && testcase.filter_match.status == "matches" {
                *runnable_counts
                    .entry(logical_suite_key.clone())
                    .or_default() += 1;
            }

            match parse_contract_path(scoped_test_name) {
                Ok(None) => {}
                Ok(Some(path)) => {
                    if testcase.ignored {
                        violations.push(format!(
                            "{logical_suite_key}: contract test `{scoped_test_name}` must not be ignored"
                        ));
                        continue;
                    }
                    if testcase.filter_match.status != "matches" {
                        violations.push(format!(
                            "{logical_suite_key}: contract test `{scoped_test_name}` was filtered out (`{}`)",
                            testcase.filter_match.status
                        ));
                        continue;
                    }
                    if !enabled_runtimes.contains(&path.runtime) {
                        violations.push(format!(
                            "{logical_suite_key}: contract test `{scoped_test_name}` targets disabled runtime `{}`",
                            path.runtime
                        ));
                        continue;
                    }
                    if !path.capability.is_enabled(&config.features) {
                        violations.push(format!(
                            "{logical_suite_key}: contract test `{scoped_test_name}` targets disabled capability `{}`",
                            path.capability
                        ));
                        continue;
                    }
                    index.insert(&logical_suite_key, path);
                }
                Err(error) => {
                    violations.push(format!("{logical_suite_key}: {error}"));
                }
            }
        }
    }

    if enabled_runtimes.len() >= 2 {
        for ((suite, scope, capability), by_runtime) in &index.groups {
            let union: BTreeSet<&str> = by_runtime
                .values()
                .flat_map(|scenarios| scenarios.iter().map(String::as_str))
                .collect();
            let group_label = format_group_label(suite, scope, *capability);
            for runtime in &enabled_runtimes {
                let present = by_runtime.get(runtime);
                let missing: Vec<&str> = union
                    .iter()
                    .copied()
                    .filter(|scenario| !present.is_some_and(|set| set.contains(*scenario)))
                    .collect();
                if !missing.is_empty() {
                    violations.push(format!(
                        "{group_label}: runtime `{runtime}` is missing scenarios present in other runtimes: [{}]",
                        missing.join(", ")
                    ));
                }
            }
        }
    }

    for suite_name in &config.required_suites {
        let suite_key = config.suite_key(suite_name);
        if !discovered_suites.contains(&suite_key) {
            violations.push(format!(
                "missing required test suite `{suite_key}` in nextest discovery output"
            ));
            continue;
        }
        for runtime in &enabled_runtimes {
            if index.count_for(&suite_key, *runtime, Capability::Core) == 0 {
                violations.push(format!(
                    "{suite_key}: no runnable `contract::{runtime}::core::*` tests discovered"
                ));
            }
        }
    }

    for capability in Capability::ALL {
        if capability == Capability::Core || !capability.is_enabled(&config.features) {
            continue;
        }
        let feature_label = capability.required_features().join("+");
        for runtime in &enabled_runtimes {
            if index.count_capability(*runtime, capability) == 0 {
                violations.push(format!(
                    "no runnable `contract::{runtime}::{capability}::*` tests discovered while `{feature_label}` is enabled"
                ));
            }
        }
    }

    if Capability::Tls.is_enabled(&config.features) {
        let tls_suite_key = config.suite_key("tls");
        let has_tls_suite = discovered_suites.contains(&tls_suite_key);
        if !has_tls_suite {
            violations.push(format!(
                "missing required TLS test suite `{tls_suite_key}` in nextest discovery output while `rustls` is enabled"
            ));
        }
        for runtime in &enabled_runtimes {
            if has_tls_suite && index.count_for(&tls_suite_key, *runtime, Capability::Tls) == 0 {
                violations.push(format!(
                    "{tls_suite_key}: no runnable `contract::{runtime}::tls::*` tests discovered while `rustls` is enabled"
                ));
            }
        }
    }

    if Capability::Dns.is_enabled(&config.features) {
        let dns_suite_key = config.suite_key("dns");
        let has_dns_suite = discovered_suites.contains(&dns_suite_key);
        if !has_dns_suite {
            violations.push(format!(
                "missing required DNS test suite `{dns_suite_key}` in nextest discovery output while `dns` is enabled"
            ));
        }
        for runtime in &enabled_runtimes {
            if has_dns_suite && index.count_for(&dns_suite_key, *runtime, Capability::Dns) == 0 {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::dns::*` tests discovered while `dns` is enabled"
                ));
            }
            if Capability::Dnssec.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::Dnssec) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::dnssec::*` tests discovered while `dnssec` is enabled"
                ));
            }
            if Capability::DnssecTls.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::DnssecTls) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::dnssec_tls::*` tests discovered while `dnssec+rustls` is enabled"
                ));
            }
            if Capability::DnsTls.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::DnsTls) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::dns_tls::*` tests discovered while `dns+rustls` is enabled"
                ));
            }
            if Capability::DnsHttp3.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::DnsHttp3) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::dns_http3::*` tests discovered while `dns+http3+rustls` is enabled"
                ));
            }
            if Capability::Dot.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::Dot) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::dot::*` tests discovered while `dot` is enabled"
                ));
            }
            if Capability::Doh.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::Doh) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::doh::*` tests discovered while `doh` is enabled"
                ));
            }
            if Capability::Doh3.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::Doh3) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::doh3::*` tests discovered while `doh3` is enabled"
                ));
            }
            if Capability::Doq.is_enabled(&config.features)
                && has_dns_suite
                && index.count_for(&dns_suite_key, *runtime, Capability::Doq) == 0
            {
                violations.push(format!(
                    "{dns_suite_key}: no runnable `contract::{runtime}::doq::*` tests discovered while `doq` is enabled"
                ));
            }
        }
    }

    if let [isolated_rt] = enabled_runtimes.as_slice()
        && matches!(isolated_rt, Runtime::Smol | Runtime::Compio)
    {
        let integration_key = config.suite_key(&format!("{isolated_rt}_integration"));
        if !discovered_suites.contains(&integration_key) {
            violations.push(format!(
                "missing isolated runtime integration suite `{integration_key}`"
            ));
        } else if runnable_counts.get(&integration_key).copied().unwrap_or(0) == 0 {
            violations.push(format!(
                "{integration_key}: no runnable tests discovered for isolated `{isolated_rt}` build"
            ));
        }
    }

    if violations.is_empty() {
        let summary = MatrixSummary {
            runtimes: enabled_runtimes,
            groups: index.groups.len(),
            total_contract_tests: index.total_contract_tests,
        };
        Ok((index, summary))
    } else {
        Err(violations)
    }
}

fn verify_against_baseline(
    target: &ContractIndex,
    target_config: &CheckConfig,
    baseline: &ContractIndex,
    baseline_config: &CheckConfig,
) -> Result<usize, Vec<String>> {
    let mut violations = Vec::new();
    let target_runtimes = target_config.enabled_runtimes();
    let baseline_runtimes = baseline_config.enabled_runtimes();
    let mut compared_groups = 0usize;

    for runtime in &target_runtimes {
        if !baseline_runtimes.contains(runtime) {
            violations.push(format!(
                "baseline feature set does not include target runtime `{runtime}`"
            ));
        }
    }
    if !violations.is_empty() {
        return Err(violations);
    }

    let mut all_keys: BTreeSet<&GroupKey> = BTreeSet::new();
    for key in baseline.groups.keys() {
        if key.2.is_enabled(&target_config.features) {
            all_keys.insert(key);
        }
    }
    for key in target.groups.keys() {
        if key.2.is_enabled(&baseline_config.features) {
            all_keys.insert(key);
        }
    }

    for key @ (suite, scope, capability) in all_keys {
        let group_label = format_group_label(suite, scope, *capability);
        for runtime in &target_runtimes {
            compared_groups += 1;
            let expected = baseline
                .groups
                .get(key)
                .and_then(|by_rt| by_rt.get(runtime));
            let actual = target.groups.get(key).and_then(|by_rt| by_rt.get(runtime));

            let missing: Vec<&str> = expected
                .into_iter()
                .flat_map(|set| set.iter().map(String::as_str))
                .filter(|name| !actual.is_some_and(|set| set.contains(*name)))
                .collect();
            let unexpected: Vec<&str> = actual
                .into_iter()
                .flat_map(|set| set.iter().map(String::as_str))
                .filter(|name| !expected.is_some_and(|set| set.contains(*name)))
                .collect();

            if !missing.is_empty() {
                violations.push(format!(
                    "{group_label} (runtime `{runtime}`): missing scenarios compared to baseline (possible feature-gate leak): [{}]",
                    missing.join(", ")
                ));
            }
            if !unexpected.is_empty() {
                violations.push(format!(
                    "{group_label} (runtime `{runtime}`): unexpected extra scenarios not present in baseline: [{}]",
                    unexpected.join(", ")
                ));
            }
        }
    }

    if violations.is_empty() {
        Ok(compared_groups)
    } else {
        Err(violations)
    }
}

fn format_group_label(suite: &str, scope: &str, capability: Capability) -> String {
    if scope.is_empty() {
        format!("{suite} [{capability}]")
    } else {
        format!("{suite} [{scope} / {capability}]")
    }
}

fn join_runtimes(runtimes: &[Runtime]) -> String {
    runtimes
        .iter()
        .copied()
        .map(Runtime::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_violations(violations: Vec<String>) -> String {
    format!(
        "test matrix check failed with {} violation(s):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn testcase(ignored: bool) -> NextestTestcase {
        NextestTestcase {
            ignored,
            filter_match: FilterMatch {
                status: "matches".to_owned(),
            },
        }
    }

    fn suite(entries: &[(&str, bool)]) -> NextestSuite {
        NextestSuite {
            testcases: entries
                .iter()
                .map(|(name, ignored)| ((*name).to_owned(), testcase(*ignored)))
                .collect(),
        }
    }

    fn all_runtimes_config() -> CheckConfig {
        CheckConfig {
            package: "aioduct".to_owned(),
            features: resolve_features("tokio,smol,compio,rustls,rustls-ring"),
            required_suites: vec![
                "basic_requests".to_owned(),
                "redirects".to_owned(),
                "transport".to_owned(),
            ],
        }
    }

    fn valid_full_list() -> NextestList {
        NextestList {
            rust_suites: BTreeMap::from([
                (
                    "aioduct::basic_requests".to_owned(),
                    suite(&[
                        ("multi_runtime::contract::tokio::core::basic_get", false),
                        ("multi_runtime::contract::smol::core::basic_get", false),
                        ("multi_runtime::contract::compio::core::basic_get", false),
                        ("tokio_cases::tokio_only_helper", false),
                    ]),
                ),
                (
                    "aioduct::redirects".to_owned(),
                    suite(&[
                        ("multi_runtime::contract::tokio::core::follows_302", false),
                        ("multi_runtime::contract::smol::core::follows_302", false),
                        ("multi_runtime::contract::compio::core::follows_302", false),
                        ("multi_runtime::contract::tokio::tls::https_only", false),
                        ("multi_runtime::contract::smol::tls::https_only", false),
                        ("multi_runtime::contract::compio::tls::https_only", false),
                    ]),
                ),
                (
                    "aioduct::tls".to_owned(),
                    suite(&[
                        (
                            "multi_runtime::contract::tokio::tls::custom_ca_https_get_http1",
                            false,
                        ),
                        (
                            "multi_runtime::contract::smol::tls::custom_ca_https_get_http1",
                            false,
                        ),
                        (
                            "multi_runtime::contract::compio::tls::custom_ca_https_get_http1",
                            false,
                        ),
                    ]),
                ),
                (
                    "aioduct::transport".to_owned(),
                    suite(&[
                        ("dns_tests::contract::tokio::core::localhost", false),
                        ("dns_tests::contract::smol::core::localhost", false),
                        ("dns_tests::contract::compio::core::localhost", false),
                    ]),
                ),
            ]),
        }
    }

    #[test]
    fn parses_valid_and_rejects_malformed_contract_paths() {
        assert_eq!(parse_contract_path("tokio_cases::basic_get").unwrap(), None);

        assert_eq!(
            parse_contract_path("multi_runtime::contract::tokio::core::follows_302").unwrap(),
            Some(ContractTestPath {
                scope: "multi_runtime".to_owned(),
                runtime: Runtime::Tokio,
                capability: Capability::Core,
                scenario: "follows_302".to_owned(),
            })
        );

        assert_eq!(
            parse_contract_path("contract::compio::tls::nested::downgrade").unwrap(),
            Some(ContractTestPath {
                scope: String::new(),
                runtime: Runtime::Compio,
                capability: Capability::Tls,
                scenario: "nested::downgrade".to_owned(),
            })
        );

        assert!(parse_contract_path("multi_runtime::contract::follows_302::tokio").is_err());
        assert!(parse_contract_path("multi_runtime::contract::tokio::follows_302").is_err());
        assert!(parse_contract_path("multi_runtime::contract::tokio::core").is_err());
        assert!(
            parse_contract_path("multi_runtime::contract::tokio::contract::core::dup").is_err()
        );
    }

    #[test]
    fn accepts_symmetric_full_matrix() {
        let config = all_runtimes_config();
        let (_, summary) = verify_matrix(&valid_full_list(), &config).unwrap();
        assert_eq!(summary.total_contract_tests, 15);
        assert_eq!(summary.groups, 5);
        assert_eq!(
            summary.runtimes,
            vec![Runtime::Tokio, Runtime::Smol, Runtime::Compio]
        );
    }

    #[test]
    fn http3_requires_each_enabled_runtime() {
        let mut config = all_runtimes_config();
        config.features.insert("http3".to_owned());
        let mut list = valid_full_list();
        let key = "aioduct::transport".to_owned();
        let add = |list: &mut NextestList, runtime: &str| {
            list.rust_suites.get_mut(&key).unwrap().testcases.insert(
                format!("contract::{runtime}::http3::rejection"),
                testcase(false),
            );
        };

        let empty = verify_matrix(&list, &config).unwrap_err();
        assert_eq!(empty.len(), 3, "{empty:?}");
        assert!(
            empty
                .iter()
                .any(|msg| msg.contains("contract::tokio::http3::*"))
        );
        assert!(
            empty
                .iter()
                .any(|msg| msg.contains("contract::smol::http3::*"))
        );
        assert!(
            empty
                .iter()
                .any(|msg| msg.contains("contract::compio::http3::*"))
        );

        add(&mut list, "tokio");
        let missing = verify_matrix(&list, &config).unwrap_err();
        assert!(
            missing
                .iter()
                .any(|msg| msg.contains("runtime `smol` is missing scenarios")),
            "{missing:?}"
        );
        assert!(
            missing
                .iter()
                .any(|msg| msg.contains("runtime `compio` is missing scenarios")),
            "{missing:?}"
        );
        assert!(
            missing
                .iter()
                .any(|msg| msg.contains("contract::smol::http3::*")),
            "{missing:?}"
        );
        assert!(
            missing
                .iter()
                .any(|msg| msg.contains("contract::compio::http3::*")),
            "{missing:?}"
        );

        add(&mut list, "smol");
        let missing_compio = verify_matrix(&list, &config).unwrap_err();
        assert!(
            missing_compio
                .iter()
                .any(|msg| msg.contains("runtime `compio` is missing scenarios")),
            "{missing_compio:?}"
        );

        add(&mut list, "compio");
        verify_matrix(&list, &config).unwrap();
    }

    #[test]
    fn dns_http3_requires_each_enabled_runtime() {
        let mut config = all_runtimes_config();
        config.features.insert("dns".to_owned());
        config.features.insert("http3".to_owned());
        let mut list = valid_full_list();
        for runtime in ["tokio", "smol", "compio"] {
            list.rust_suites
                .get_mut("aioduct::transport")
                .unwrap()
                .testcases
                .insert(
                    format!("contract::{runtime}::http3::rejection"),
                    testcase(false),
                );
        }
        list.rust_suites.insert(
            "aioduct::dns".to_owned(),
            suite(&[
                ("multi_runtime::contract::tokio::dns::resolve", false),
                ("multi_runtime::contract::smol::dns::resolve", false),
                ("multi_runtime::contract::compio::dns::resolve", false),
                (
                    "https_service_binding::contract::tokio::dns_tls::basic",
                    false,
                ),
                (
                    "https_service_binding::contract::smol::dns_tls::basic",
                    false,
                ),
                (
                    "https_service_binding::contract::compio::dns_tls::basic",
                    false,
                ),
            ]),
        );

        let empty = verify_matrix(&list, &config).unwrap_err();
        assert!(
            empty
                .iter()
                .any(|msg| msg.contains("contract::tokio::dns_http3::*")),
            "{empty:?}"
        );
        assert!(
            empty
                .iter()
                .any(|msg| msg.contains("contract::smol::dns_http3::*")),
            "{empty:?}"
        );
        assert!(
            empty
                .iter()
                .any(|msg| msg.contains("contract::compio::dns_http3::*")),
            "{empty:?}"
        );

        let dns_suite = list.rust_suites.get_mut("aioduct::dns").unwrap();
        dns_suite.testcases.insert(
            "https_service_binding_h3::contract::tokio::dns_http3::first_hop".to_owned(),
            testcase(false),
        );
        let missing = verify_matrix(&list, &config).unwrap_err();
        assert!(
            missing
                .iter()
                .any(|msg| msg.contains("runtime `smol` is missing scenarios")),
            "{missing:?}"
        );
        assert!(
            missing
                .iter()
                .any(|msg| msg.contains("runtime `compio` is missing scenarios")),
            "{missing:?}"
        );

        list.rust_suites
            .get_mut("aioduct::dns")
            .unwrap()
            .testcases
            .insert(
                "https_service_binding_h3::contract::smol::dns_http3::first_hop".to_owned(),
                testcase(false),
            );
        let missing_compio = verify_matrix(&list, &config).unwrap_err();
        assert!(
            missing_compio
                .iter()
                .any(|msg| msg.contains("runtime `compio` is missing scenarios")),
            "{missing_compio:?}"
        );

        list.rust_suites
            .get_mut("aioduct::dns")
            .unwrap()
            .testcases
            .insert(
                "https_service_binding_h3::contract::compio::dns_http3::first_hop".to_owned(),
                testcase(false),
            );
        verify_matrix(&list, &config).unwrap();
    }

    #[test]
    fn enforces_every_enabled_non_core_capability_bucket() {
        for capability in Capability::ALL {
            if matches!(
                capability,
                Capability::Core
                    | Capability::Tls
                    | Capability::Dns
                    | Capability::Dnssec
                    | Capability::DnssecTls
                    | Capability::DnsTls
                    | Capability::DnsHttp3
                    | Capability::Dot
                    | Capability::Doh
                    | Capability::Doh3
                    | Capability::Doq
            ) {
                continue;
            }
            let mut config = all_runtimes_config();
            for feature in capability.required_features() {
                config.features.insert((*feature).to_owned());
            }

            let empty_violations = verify_matrix(&valid_full_list(), &config).unwrap_err();
            let expected_runtimes = Runtime::ALL;
            assert_eq!(
                empty_violations.len(),
                expected_runtimes.len(),
                "capability `{capability}` produced unexpected violations: {empty_violations:?}"
            );
            for runtime in expected_runtimes {
                assert!(
                    empty_violations
                        .iter()
                        .any(|msg| msg.contains(&format!("contract::{runtime}::{capability}::*"))),
                    "missing violation for `{runtime}` / `{capability}` in {empty_violations:?}"
                );
            }

            let mut populated = valid_full_list();
            let transport = populated.rust_suites.get_mut("aioduct::transport").unwrap();
            for runtime in expected_runtimes {
                transport.testcases.insert(
                    format!("contract::{runtime}::{capability}::smoke"),
                    testcase(false),
                );
            }
            verify_matrix(&populated, &config)
                .unwrap_or_else(|err| panic!("populated `{capability}` should pass, got {err:?}"));
        }
    }

    #[test]
    fn catches_missing_tls_suite_contract_tests() {
        let mut missing_binary = valid_full_list();
        missing_binary.rust_suites.remove("aioduct::tls");
        let violations = verify_matrix(&missing_binary, &all_runtimes_config()).unwrap_err();
        assert!(
            violations
                .iter()
                .any(|msg| msg.contains("missing required TLS test suite `aioduct::tls`")),
            "unexpected violations: {violations:?}"
        );

        let mut empty_tls_suite = valid_full_list();
        empty_tls_suite
            .rust_suites
            .insert("aioduct::tls".to_owned(), suite(&[("tokio_only", false)]));
        let violations = verify_matrix(&empty_tls_suite, &all_runtimes_config()).unwrap_err();
        for runtime in ["tokio", "smol", "compio"] {
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::tls:")
                    && msg.contains(&format!("contract::{runtime}::tls::*"))),
                "missing violation for `{runtime}` in {violations:?}"
            );
        }
    }

    #[test]
    fn catches_missing_compio_scenario_without_hardcoded_names() {
        let mut list = valid_full_list();
        list.rust_suites
            .get_mut("aioduct::redirects")
            .unwrap()
            .testcases
            .remove("multi_runtime::contract::compio::core::follows_302");

        let violations = verify_matrix(&list, &all_runtimes_config()).unwrap_err();
        assert!(
            violations
                .iter()
                .any(|msg| msg.contains("runtime `compio` is missing scenarios")
                    && msg.contains("follows_302")),
            "unexpected violations: {violations:?}"
        );
    }

    #[test]
    fn catches_ignored_contract_test() {
        let mut list = valid_full_list();
        list.rust_suites
            .get_mut("aioduct::redirects")
            .unwrap()
            .testcases
            .get_mut("multi_runtime::contract::smol::tls::https_only")
            .unwrap()
            .ignored = true;

        let violations = verify_matrix(&list, &all_runtimes_config()).unwrap_err();
        assert!(
            violations
                .iter()
                .any(|msg| msg.contains("must not be ignored") && msg.contains("https_only")),
            "unexpected violations: {violations:?}"
        );
    }

    #[test]
    fn catches_missing_tls_in_isolated_runtime_build() {
        let config = CheckConfig {
            package: "aioduct".to_owned(),
            features: resolve_features("wasmtime,smol,rustls,rustls-ring"),
            required_suites: vec![
                "basic_requests".to_owned(),
                "redirects".to_owned(),
                "transport".to_owned(),
            ],
        };
        let list = NextestList {
            rust_suites: BTreeMap::from([
                (
                    "aioduct::basic_requests".to_owned(),
                    suite(&[("multi_runtime::contract::smol::core::basic_get", false)]),
                ),
                (
                    "aioduct::redirects".to_owned(),
                    suite(&[
                        ("multi_runtime::contract::smol::core::follows_302", false),
                        ("multi_runtime::contract::smol::tls::https_only", false),
                    ]),
                ),
                (
                    "aioduct::tls".to_owned(),
                    suite(&[("tokio_only_placeholder", false)]),
                ),
                (
                    "aioduct::transport".to_owned(),
                    suite(&[
                        ("dns_tests::contract::smol::core::localhost", false),
                        ("wasmtime_host::contract::smol::wasmtime::forward", false),
                    ]),
                ),
                (
                    "aioduct::smol_integration".to_owned(),
                    suite(&[("smol_plain_test", false)]),
                ),
            ]),
        };

        let violations = verify_matrix(&list, &config).unwrap_err();
        assert!(
            violations
                .iter()
                .any(|msg| msg.contains("aioduct::tls:") && msg.contains("contract::smol::tls::*")),
            "unexpected violations: {violations:?}"
        );
    }

    #[test]
    fn catches_tokio_feature_leak_via_baseline_comparison() {
        let mut baseline_config = all_runtimes_config();
        baseline_config.features.insert("wasmtime".to_owned());
        let mut baseline_list = valid_full_list();
        for runtime in ["tokio", "smol", "compio"] {
            baseline_list
                .rust_suites
                .get_mut("aioduct::transport")
                .unwrap()
                .testcases
                .insert(
                    format!("wasmtime_host::contract::{runtime}::wasmtime::forward"),
                    testcase(false),
                );
        }
        let (baseline_index, _) = verify_matrix(&baseline_list, &baseline_config).unwrap();

        let isolated_config = CheckConfig {
            package: "aioduct".to_owned(),
            features: resolve_features("wasmtime,smol,rustls,rustls-ring"),
            required_suites: vec![
                "basic_requests".to_owned(),
                "redirects".to_owned(),
                "transport".to_owned(),
            ],
        };
        let isolated_list = NextestList {
            rust_suites: BTreeMap::from([
                (
                    "aioduct::basic_requests".to_owned(),
                    suite(&[("multi_runtime::contract::smol::core::basic_get", false)]),
                ),
                (
                    "aioduct::redirects".to_owned(),
                    suite(&[
                        ("multi_runtime::contract::smol::core::follows_302", false),
                        (
                            "multi_runtime::contract::smol::core::extra_only_case",
                            false,
                        ),
                    ]),
                ),
                (
                    "aioduct::tls".to_owned(),
                    suite(&[(
                        "multi_runtime::contract::smol::tls::custom_ca_https_get_http1",
                        false,
                    )]),
                ),
                (
                    "aioduct::transport".to_owned(),
                    suite(&[
                        ("dns_tests::contract::smol::core::localhost", false),
                        ("wasmtime_host::contract::smol::wasmtime::forward", false),
                    ]),
                ),
                (
                    "aioduct::smol_integration".to_owned(),
                    suite(&[("smol_plain_test", false)]),
                ),
            ]),
        };

        // Pretend TLS contract disappeared when tokio was turned off.
        let (mut isolated_index, _) = {
            let mut with_tls = isolated_list;
            with_tls
                .rust_suites
                .get_mut("aioduct::redirects")
                .unwrap()
                .testcases
                .insert(
                    "multi_runtime::contract::smol::tls::other_tls".to_owned(),
                    testcase(false),
                );
            verify_matrix(&with_tls, &isolated_config).unwrap()
        };
        // Remove https_only from isolated index to simulate a missing baseline scenario.
        isolated_index
            .groups
            .get_mut(&(
                "aioduct::redirects".to_owned(),
                "multi_runtime".to_owned(),
                Capability::Tls,
            ))
            .unwrap()
            .get_mut(&Runtime::Smol)
            .unwrap()
            .remove("https_only");

        let violations = verify_against_baseline(
            &isolated_index,
            &isolated_config,
            &baseline_index,
            &baseline_config,
        )
        .unwrap_err();
        assert!(
            violations
                .iter()
                .any(|msg| msg.contains("missing scenarios compared to baseline")
                    && msg.contains("https_only")),
            "unexpected violations: {violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|msg| msg.contains("unexpected extra scenarios")
                    && msg.contains("extra_only_case")),
            "unexpected violations: {violations:?}"
        );
    }

    #[test]
    fn catches_missing_dns_suite_contract_tests() {
        let mut config = all_runtimes_config();
        config.features.insert("dns".to_owned());

        let missing_binary = valid_full_list();
        let violations = verify_matrix(&missing_binary, &config).unwrap_err();
        assert!(
            violations
                .iter()
                .any(|msg| msg.contains("missing required DNS test suite `aioduct::dns`")),
            "unexpected violations: {violations:?}"
        );

        let mut empty_dns_suite = valid_full_list();
        empty_dns_suite
            .rust_suites
            .insert("aioduct::dns".to_owned(), suite(&[("tokio_only", false)]));
        let violations = verify_matrix(&empty_dns_suite, &config).unwrap_err();
        for runtime in ["tokio", "smol", "compio"] {
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::dns::*"))),
                "missing violation for `{runtime}` in {violations:?}"
            );
        }
    }

    #[test]
    fn catches_missing_dot_and_doh_suite_contract_tests() {
        let mut config = all_runtimes_config();
        config.features.insert("dns".to_owned());
        config.features.insert("dot".to_owned());
        config.features.insert("doh".to_owned());
        config.features.insert("doh3".to_owned());
        config.features.insert("doq".to_owned());

        let mut dns_only_suite = valid_full_list();
        dns_only_suite.rust_suites.insert(
            "aioduct::dns".to_owned(),
            suite(&[
                ("multi_runtime::contract::tokio::dns::resolve", false),
                ("multi_runtime::contract::smol::dns::resolve", false),
                ("multi_runtime::contract::compio::dns::resolve", false),
            ]),
        );
        let violations = verify_matrix(&dns_only_suite, &config).unwrap_err();
        for runtime in ["tokio", "smol", "compio"] {
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::dns_tls::*"))),
                "missing dns_tls violation for `{runtime}` in {violations:?}"
            );
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::dot::*"))),
                "missing dot violation for `{runtime}` in {violations:?}"
            );
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::doh::*"))),
                "missing doh violation for `{runtime}` in {violations:?}"
            );
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::doh3::*"))),
                "missing doh3 violation for `{runtime}` in {violations:?}"
            );
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::doq::*"))),
                "missing doq violation for `{runtime}` in {violations:?}"
            );
        }
    }

    #[test]
    fn catches_missing_dnssec_and_dnssec_tls_suite_contract_tests() {
        let mut config = all_runtimes_config();
        config.features.insert("dns".to_owned());
        config.features.insert("dnssec".to_owned());

        let mut dns_only_suite = valid_full_list();
        dns_only_suite.rust_suites.insert(
            "aioduct::dns".to_owned(),
            suite(&[
                ("multi_runtime::contract::tokio::dns::resolve", false),
                ("multi_runtime::contract::smol::dns::resolve", false),
                ("multi_runtime::contract::compio::dns::resolve", false),
            ]),
        );
        let violations = verify_matrix(&dns_only_suite, &config).unwrap_err();
        for runtime in ["tokio", "smol", "compio"] {
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::dnssec::*"))),
                "missing dnssec violation for `{runtime}` in {violations:?}"
            );
            assert!(
                violations.iter().any(|msg| msg.contains("aioduct::dns:")
                    && msg.contains(&format!("contract::{runtime}::dnssec_tls::*"))),
                "missing dnssec_tls violation for `{runtime}` in {violations:?}"
            );
        }
    }

    #[test]
    fn resolves_aioduct_feature_implications() {
        let doh = resolve_features("doh");
        assert!(doh.contains("dns"));
        assert!(doh.contains("rustls"));
        assert!(!doh.contains("tokio"));

        let dot = resolve_features("dot");
        assert!(dot.contains("dns"));
        assert!(dot.contains("rustls"));
        assert!(!dot.contains("tokio"));

        let doq = resolve_features("doq");
        assert!(doq.contains("dns"));
        assert!(doq.contains("rustls"));
        assert!(!doq.contains("tokio"));

        let doh3 = resolve_features("doh3");
        assert!(doh3.contains("dns"));
        assert!(doh3.contains("rustls"));
        assert!(!doh3.contains("tokio"));
        assert!(!doh3.contains("doh"));
        assert!(!doh3.contains("http3"));

        let native_roots = resolve_features("rustls-native-roots");
        assert!(native_roots.contains("rustls"));
        assert!(!native_roots.contains("tokio"));

        let dns_only = resolve_features("dns");
        assert!(dns_only.contains("dns"));
        assert!(!dns_only.contains("tokio"));

        let dnssec_only = resolve_features("dnssec");
        assert!(dnssec_only.contains("dns"));
        assert!(dnssec_only.contains("dnssec"));
        assert!(!dnssec_only.contains("rustls"));
        assert!(!dnssec_only.contains("tokio"));
    }

    #[test]
    fn validates_bundled_integration_binaries_and_isolated_runtime_modules() {
        let bundled = NextestList {
            rust_suites: BTreeMap::from([
                (
                    "aioduct::integration_client".to_owned(),
                    suite(&[
                        (
                            "basic_requests::multi_runtime::contract::tokio::core::basic_get",
                            false,
                        ),
                        (
                            "basic_requests::multi_runtime::contract::smol::core::basic_get",
                            false,
                        ),
                        (
                            "basic_requests::multi_runtime::contract::compio::core::basic_get",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::tokio::core::follows_302",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::smol::core::follows_302",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::compio::core::follows_302",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::tokio::tls::https_only",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::smol::tls::https_only",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::compio::tls::https_only",
                            false,
                        ),
                    ]),
                ),
                (
                    "aioduct::integration_transport".to_owned(),
                    suite(&[
                        (
                            "tls::multi_runtime::contract::tokio::tls::custom_ca_https_get_http1",
                            false,
                        ),
                        (
                            "tls::multi_runtime::contract::smol::tls::custom_ca_https_get_http1",
                            false,
                        ),
                        (
                            "tls::multi_runtime::contract::compio::tls::custom_ca_https_get_http1",
                            false,
                        ),
                        (
                            "transport::dns_tests::contract::tokio::core::localhost",
                            false,
                        ),
                        (
                            "transport::dns_tests::contract::smol::core::localhost",
                            false,
                        ),
                        (
                            "transport::dns_tests::contract::compio::core::localhost",
                            false,
                        ),
                        (
                            "transport::wasmtime_host::contract::tokio::wasmtime::forward",
                            false,
                        ),
                        (
                            "transport::wasmtime_host::contract::smol::wasmtime::forward",
                            false,
                        ),
                        (
                            "transport::wasmtime_host::contract::compio::wasmtime::forward",
                            false,
                        ),
                    ]),
                ),
            ]),
        };

        let mut config = all_runtimes_config();
        config.features.insert("wasmtime".to_owned());
        let (baseline_index, summary) = verify_matrix(&bundled, &config).unwrap();
        assert_eq!(summary.total_contract_tests, 18);
        assert_eq!(summary.groups, 6);

        let isolated_config = CheckConfig {
            package: "aioduct".to_owned(),
            features: resolve_features("wasmtime,smol,rustls,rustls-ring"),
            required_suites: vec![
                "basic_requests".to_owned(),
                "redirects".to_owned(),
                "transport".to_owned(),
            ],
        };
        let isolated_bundled = NextestList {
            rust_suites: BTreeMap::from([
                (
                    "aioduct::integration_client".to_owned(),
                    suite(&[
                        (
                            "basic_requests::multi_runtime::contract::smol::core::basic_get",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::smol::core::follows_302",
                            false,
                        ),
                        (
                            "redirects::multi_runtime::contract::smol::tls::https_only",
                            false,
                        ),
                    ]),
                ),
                (
                    "aioduct::integration_transport".to_owned(),
                    suite(&[
                        (
                            "tls::multi_runtime::contract::smol::tls::custom_ca_https_get_http1",
                            false,
                        ),
                        (
                            "transport::dns_tests::contract::smol::core::localhost",
                            false,
                        ),
                        (
                            "transport::wasmtime_host::contract::smol::wasmtime::forward",
                            false,
                        ),
                    ]),
                ),
                (
                    "aioduct::integration_http".to_owned(),
                    suite(&[("smol_integration::explicit_h3_unsupported", false)]),
                ),
            ]),
        };
        let (isolated_index, _) = verify_matrix(&isolated_bundled, &isolated_config).unwrap();
        assert_eq!(
            verify_against_baseline(&isolated_index, &isolated_config, &baseline_index, &config)
                .unwrap(),
            6
        );

        let mut missing_smol_module = isolated_bundled;
        missing_smol_module
            .rust_suites
            .remove("aioduct::integration_http");
        let violations = verify_matrix(&missing_smol_module, &isolated_config).unwrap_err();
        assert!(
            violations.iter().any(|msg| msg.contains(
                "missing isolated runtime integration suite `aioduct::smol_integration`"
            )),
            "unexpected violations: {violations:?}"
        );
    }
}
