use std::fs;
use std::path::{Component, Path, PathBuf};

const ROOT_FILES: &[&str] = &[
    "AGENTS.md",
    "CONTRIBUTING.md",
    "README.md",
    ".duvet/README.md",
];
const RECURSIVE_DIRS: &[&str] = &[".agents", "contributing", "docs"];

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

    let summary = check_repo_links(&root)?;
    println!(
        "verified {} local Markdown links across {} files",
        summary.links_checked, summary.files_checked
    );
    Ok(())
}

fn print_help() {
    eprintln!(
        "\
Usage: cargo xtask check-docs-links [--root <PATH>]

Verify that local Markdown links in AGENTS.md, CONTRIBUTING.md, README.md,
.duvet/README.md, .agents/, contributing/, and docs/ (excluding generated
docs/book/) resolve within the repository and do not use local filesystem URIs."
    );
}

#[derive(Debug, PartialEq, Eq)]
struct LinkCheckSummary {
    files_checked: usize,
    links_checked: usize,
}

fn check_repo_links(root: &Path) -> Result<LinkCheckSummary, String> {
    let canonical_root = fs::canonicalize(root)
        .map_err(|err| format!("failed to canonicalize root `{}`: {err}", root.display()))?;

    let mut files = Vec::new();
    for rel in ROOT_FILES {
        let candidate = canonical_root.join(rel);
        if candidate.is_file() {
            files.push(candidate);
        }
    }
    for rel_dir in RECURSIVE_DIRS {
        let dir = canonical_root.join(rel_dir);
        if dir.is_dir() {
            collect_markdown_files(&canonical_root, &dir, &mut files)?;
        }
    }
    files.sort();
    files.dedup();

    let mut violations = Vec::new();
    let mut links_checked = 0usize;

    for file in &files {
        let content = fs::read_to_string(file)
            .map_err(|err| format!("failed to read `{}`: {err}", file.display()))?;
        let display_file = file
            .strip_prefix(&canonical_root)
            .unwrap_or(file)
            .display()
            .to_string();

        for link in extract_markdown_links(&content) {
            if let Some(problem) = validate_link(&canonical_root, file, &link, &mut links_checked) {
                violations.push(format!("{display_file}:{}: {problem}", link.line));
            }
        }
    }

    if violations.is_empty() {
        Ok(LinkCheckSummary {
            files_checked: files.len(),
            links_checked,
        })
    } else {
        Err(format!(
            "docs link check failed with {} violation(s):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ))
    }
}

fn collect_markdown_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory `{}`: {err}", dir.display()))?;

    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to read entry in `{}`: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            if path.strip_prefix(root).ok() == Some(Path::new("docs/book")) {
                continue;
            }
            collect_markdown_files(root, &path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
            out.push(path);
        }
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct ExtractedLink {
    line: usize,
    target: String,
}

fn extract_markdown_links(content: &str) -> Vec<ExtractedLink> {
    let mut links = Vec::new();
    let mut active_fence: Option<(char, usize)> = None;

    for (index, raw_line) in content.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw_line.trim_start();

        if let Some((fence_char, fence_len)) = active_fence {
            if is_closing_fence(trimmed, fence_char, fence_len) {
                active_fence = None;
            }
            continue;
        }
        if let Some(fence) = opening_fence(trimmed) {
            active_fence = Some(fence);
            continue;
        }

        extract_inline_links_from_line(raw_line, line_no, &mut links);
    }

    links
}

fn opening_fence(trimmed: &str) -> Option<(char, usize)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|ch| *ch == first).count();
    (count >= 3).then_some((first, count))
}

fn is_closing_fence(trimmed: &str, fence_char: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|ch| *ch == fence_char).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn extract_inline_links_from_line(line: &str, line_no: usize, out: &mut Vec<ExtractedLink>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            let ticks = bytes[i..].iter().take_while(|b| **b == b'`').count();
            i += ticks;
            while i < bytes.len() {
                if bytes[i] == b'`' {
                    let close = bytes[i..].iter().take_while(|b| **b == b'`').count();
                    i += close;
                    if close == ticks {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }

        if bytes[i] == b'[' {
            let mut j = i + 1;
            let mut bracket_depth = 1usize;
            while j < bytes.len() && bracket_depth > 0 {
                match bytes[j] {
                    b'\\' => j = (j + 2).min(bytes.len()),
                    b'[' => {
                        bracket_depth += 1;
                        j += 1;
                    }
                    b']' => {
                        bracket_depth -= 1;
                        j += 1;
                    }
                    _ => j += 1,
                }
            }

            if bracket_depth == 0 && j < bytes.len() && bytes[j] == b'(' {
                let start = j + 1;
                let mut k = start;
                let mut paren_depth = 1usize;
                while k < bytes.len() && paren_depth > 0 {
                    match bytes[k] {
                        b'\\' => k = (k + 2).min(bytes.len()),
                        b'(' => {
                            paren_depth += 1;
                            k += 1;
                        }
                        b')' => {
                            paren_depth -= 1;
                            k += 1;
                        }
                        _ => k += 1,
                    }
                }
                if paren_depth == 0 {
                    let raw_target = line[start..k - 1].trim();
                    if !raw_target.is_empty() {
                        out.push(ExtractedLink {
                            line: line_no,
                            target: raw_target.to_owned(),
                        });
                    }
                    i = k;
                    continue;
                }
            }
        }

        i += 1;
    }
}

fn validate_link(
    canonical_root: &Path,
    file: &Path,
    link: &ExtractedLink,
    links_checked: &mut usize,
) -> Option<String> {
    let target = strip_link_title(&link.target);
    let target = target
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(target)
        .trim();

    if target.is_empty() || target.starts_with('#') {
        return None;
    }
    if target.starts_with("http://")
        || target.starts_with("https://")
        || target.starts_with("mailto:")
        || target.starts_with("ftp://")
    {
        return None;
    }
    if target.contains('{') || target.contains('}') {
        return None;
    }

    *links_checked += 1;

    if target.starts_with("file://") {
        return Some(format!(
            "disallowed local `file://` URI `{target}` (use a repository-relative path)"
        ));
    }

    let path_part = target.split(['#', '?']).next().unwrap_or_default().trim();
    if path_part.is_empty() {
        return None;
    }

    if Path::new(path_part).is_absolute() {
        return Some(format!(
            "disallowed absolute link path `{target}` (use a repository-relative path)"
        ));
    }

    let parent = file.parent().unwrap_or(canonical_root);
    let normalized = normalize_path(&parent.join(path_part));
    if !normalized.starts_with(canonical_root) {
        return Some(format!(
            "relative link `{target}` escapes the repository root"
        ));
    }
    if !normalized.exists() {
        return Some(format!("broken local link `{target}`"));
    }

    None
}

fn strip_link_title(raw: &str) -> &str {
    if raw.starts_with('<')
        && let Some(end) = raw.find('>')
    {
        return &raw[..=end];
    }
    raw.split_whitespace().next().unwrap_or(raw)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_links_inside_fenced_and_inline_code() {
        let doc = "\
See [real](docs/guide.md) and `[inline](missing.md)`.

```markdown
[fenced](also-missing.md)
```

~~~text
[tilde](still-missing.md)
~~~

And [second](README.md#top \"title\").
";
        let links = extract_markdown_links(doc);
        assert_eq!(
            links,
            vec![
                ExtractedLink {
                    line: 1,
                    target: "docs/guide.md".to_owned(),
                },
                ExtractedLink {
                    line: 11,
                    target: "README.md#top \"title\"".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn validates_existing_broken_and_disallowed_links() {
        let temp_root = std::env::temp_dir().join(format!(
            "aioduct-xtask-docs-links-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_root);
        fs::create_dir_all(temp_root.join("docs/book")).unwrap();
        fs::write(temp_root.join("docs/guide.md"), "# Guide\n").unwrap();
        fs::write(
            temp_root.join("docs/book/generated.md"),
            "[broken](nope.md)\n",
        )
        .unwrap();
        fs::write(
            temp_root.join("AGENTS.md"),
            "[ok](docs/guide.md#intro) [ext](https://example.com)\n",
        )
        .unwrap();
        fs::create_dir_all(temp_root.join("contributing")).unwrap();
        fs::write(
            temp_root.join("CONTRIBUTING.md"),
            "[standards](contributing/rust-coding-standards.md)\n",
        )
        .unwrap();
        fs::write(
            temp_root.join("contributing/rust-coding-standards.md"),
            "[guide](../docs/guide.md)\n",
        )
        .unwrap();

        let ok = check_repo_links(&temp_root).unwrap();
        assert_eq!(ok.files_checked, 4);
        assert_eq!(ok.links_checked, 3);

        fs::write(
            temp_root.join("AGENTS.md"),
            "[bad](docs/missing.md)\n[uri](file:///tmp/x)\n[abs](/etc/hosts)\n",
        )
        .unwrap();
        let err = check_repo_links(&temp_root).unwrap_err();
        assert!(err.contains("broken local link `docs/missing.md`"), "{err}");
        assert!(err.contains("disallowed local `file://` URI"), "{err}");
        assert!(err.contains("disallowed absolute link path"), "{err}");

        let _ = fs::remove_dir_all(&temp_root);
    }
}
