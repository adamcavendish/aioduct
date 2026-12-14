use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const CARGO_TOML_REL: &str = "crates/aioduct/Cargo.toml";
const FEATURE_DOCS_REL: &str = "docs/src/feature_flags.md";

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

    let count = check_repo_feature_docs(&root)?;
    println!("verified {count} public Cargo features match `{FEATURE_DOCS_REL}`");
    Ok(())
}

fn print_help() {
    eprintln!(
        "\
Usage: cargo xtask check-feature-docs [--root <PATH>]

Verify that every public feature in `crates/aioduct/Cargo.toml` (excluding
`default` and `__*` internal features) has a matching row in the
`## Available Features` table of `docs/src/feature_flags.md`."
    );
}

fn check_repo_feature_docs(root: &Path) -> Result<usize, String> {
    let cargo_path = root.join(CARGO_TOML_REL);
    let docs_path = root.join(FEATURE_DOCS_REL);

    let cargo_content = fs::read_to_string(&cargo_path)
        .map_err(|err| format!("failed to read `{}`: {err}", cargo_path.display()))?;
    let docs_content = fs::read_to_string(&docs_path)
        .map_err(|err| format!("failed to read `{}`: {err}", docs_path.display()))?;

    let cargo_features = parse_public_cargo_features(&cargo_content);
    let doc_features = parse_documented_features(&docs_content)?;

    verify_feature_parity(&cargo_features, &doc_features)
}

fn parse_public_cargo_features(content: &str) -> BTreeSet<String> {
    let mut features = BTreeSet::new();
    let mut in_features = false;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_features = line == "[features]";
            continue;
        }
        if !in_features {
            continue;
        }

        let Some((name, _)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim().trim_matches('"');
        if name.is_empty() || name == "default" || name.starts_with("__") {
            continue;
        }
        features.insert(name.to_owned());
    }

    features
}

fn parse_documented_features(content: &str) -> Result<BTreeSet<String>, String> {
    let mut features = BTreeSet::new();
    let mut in_section = false;
    let mut saw_table = false;
    let mut saw_separator = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "## Available Features" {
            in_section = true;
            continue;
        }
        if !in_section {
            continue;
        }
        if trimmed.starts_with("## ") {
            break;
        }

        if trimmed.starts_with('|') {
            saw_table = true;
            let mut cells = trimmed.split('|').skip(1);
            let Some(first_cell) = cells.next() else {
                continue;
            };
            let cell = first_cell.trim();
            if cell.eq_ignore_ascii_case("feature") {
                continue;
            }
            if !cell.is_empty() && cell.chars().all(|ch| ch == '-' || ch == ':') {
                saw_separator = true;
                continue;
            }
            if !saw_separator {
                continue;
            }
            if let Some(name) = cell
                .strip_prefix('`')
                .and_then(|rest| rest.strip_suffix('`'))
                && !name.is_empty()
            {
                features.insert(name.to_owned());
            }
        } else if saw_table {
            break;
        }
    }

    if !in_section || !saw_table {
        return Err(format!(
            "could not find `## Available Features` table in `{FEATURE_DOCS_REL}`"
        ));
    }

    Ok(features)
}

fn verify_feature_parity(
    cargo_features: &BTreeSet<String>,
    doc_features: &BTreeSet<String>,
) -> Result<usize, String> {
    let mut violations = Vec::new();

    let missing: Vec<&str> = cargo_features
        .difference(doc_features)
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        violations.push(format!(
            "public Cargo features missing from `{FEATURE_DOCS_REL}`: [{}]",
            missing.join(", ")
        ));
    }

    let stale: Vec<&str> = doc_features
        .difference(cargo_features)
        .map(String::as_str)
        .collect();
    if !stale.is_empty() {
        violations.push(format!(
            "documented features in `{FEATURE_DOCS_REL}` not found in `{CARGO_TOML_REL}`: [{}]",
            stale.join(", ")
        ));
    }

    if violations.is_empty() {
        Ok(cargo_features.len())
    } else {
        Err(format!(
            "feature documentation check failed:\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_public_features_and_skips_internal_and_multiline_entries() {
        let toml = r#"
[package]
name = "aioduct"

[features]
default = []
tokio = ["dep:tokio"]
wasmtime = [
    "dep:wasmtime",
    "dep:wasmtime-wasi",
]
__internal-no-runtime = []
__bench = []

[dependencies]
serde = "1"
"#;
        let parsed = parse_public_cargo_features(toml);
        assert_eq!(
            parsed,
            BTreeSet::from(["tokio".to_owned(), "wasmtime".to_owned()])
        );
    }

    #[test]
    fn detects_missing_and_stale_documented_features() {
        let cargo = BTreeSet::from(["tokio".to_owned(), "smol".to_owned()]);
        let docs = parse_documented_features(
            "\
# Feature Flags

## Available Features

| Feature | Stability | Description |
|---------|-----------|-------------|
| `tokio` | Stable    | Tokio       |
| `ghost` | Stable    | Removed     |
",
        )
        .unwrap();

        let err = verify_feature_parity(&cargo, &docs).unwrap_err();
        assert!(err.contains("missing from"), "{err}");
        assert!(err.contains("smol"), "{err}");
        assert!(err.contains("not found in"), "{err}");
        assert!(err.contains("ghost"), "{err}");
    }
}
