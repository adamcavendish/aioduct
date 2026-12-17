use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

const DEFAULT_ISSUE_TITLE: &str = "Fuzzing failure on scheduled run";
const DEFAULT_ISSUE_LABEL: &str = "fuzz";
const DEFAULT_LABEL_COLOR: &str = "b60205";
const DEFAULT_LABEL_DESCRIPTION: &str = "Continuous fuzzing crash or invariant failure";

#[derive(Debug, Clone)]
pub(crate) struct PublishIssueArgs {
    pub(crate) repo: String,
    pub(crate) body_file: PathBuf,
    pub(crate) title: String,
    pub(crate) label: String,
    pub(crate) show_help: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct ExistingIssue {
    number: u64,
}

pub(crate) fn parse_publish_issue_args(
    mut args: impl Iterator<Item = String>,
) -> Result<PublishIssueArgs, String> {
    let mut repo = None;
    let mut body_file = None;
    let mut title = DEFAULT_ISSUE_TITLE.to_owned();
    let mut label = DEFAULT_ISSUE_LABEL.to_owned();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(PublishIssueArgs {
                    repo: String::new(),
                    body_file: PathBuf::new(),
                    title,
                    label,
                    show_help: true,
                });
            }
            "--repo" => repo = Some(next_non_empty(&mut args, &arg)?),
            "--body-file" => body_file = Some(PathBuf::from(next_non_empty(&mut args, &arg)?)),
            "--title" => title = next_non_empty(&mut args, &arg)?,
            "--label" => label = next_non_empty(&mut args, &arg)?,
            other => {
                return Err(format!(
                    "unknown argument `{other}` for `fuzz publish-issue` (run `--help` for usage)"
                ));
            }
        }
    }

    let repo = repo.ok_or_else(|| "missing required `--repo <OWNER/REPO>` argument".to_owned())?;
    validate_repo(&repo)?;
    let body_file =
        body_file.ok_or_else(|| "missing required `--body-file <PATH>` argument".to_owned())?;

    Ok(PublishIssueArgs {
        repo,
        body_file,
        title,
        label,
        show_help: false,
    })
}

pub(crate) fn run_publish_issue(cli: PublishIssueArgs) -> Result<(), String> {
    let body = fs::read_to_string(&cli.body_file)
        .map_err(|err| format!("failed to read `{}`: {err}", cli.body_file.display()))?;
    if body.trim().is_empty() {
        return Ok(());
    }

    ensure_label(&cli.repo, &cli.label)?;
    let body_arg = path_to_str(&cli.body_file)?;

    if let Some(existing_number) = find_open_issue(&cli.repo, &cli.label)? {
        run_gh(&[
            "issue",
            "comment",
            &existing_number.to_string(),
            "--repo",
            &cli.repo,
            "--body-file",
            body_arg,
        ])?;
    } else {
        run_gh(&[
            "issue",
            "create",
            "--repo",
            &cli.repo,
            "--title",
            &cli.title,
            "--label",
            "bug",
            "--label",
            &cli.label,
            "--body-file",
            body_arg,
        ])?;
    }

    Ok(())
}

fn ensure_label(repo: &str, label: &str) -> Result<(), String> {
    run_gh(&[
        "label",
        "create",
        label,
        "--repo",
        repo,
        "--color",
        DEFAULT_LABEL_COLOR,
        "--description",
        DEFAULT_LABEL_DESCRIPTION,
        "--force",
    ])?;
    Ok(())
}

fn find_open_issue(repo: &str, label: &str) -> Result<Option<u64>, String> {
    let stdout = run_gh(&[
        "issue", "list", "--repo", repo, "--state", "open", "--label", label, "--limit", "10",
        "--json", "number",
    ])?;
    parse_existing_issue_number(&stdout)
}

fn parse_existing_issue_number(json_output: &str) -> Result<Option<u64>, String> {
    let issues: Vec<ExistingIssue> = serde_json::from_str(json_output)
        .map_err(|err| format!("failed to parse `gh issue list --json number` output: {err}"))?;
    Ok(issues.first().map(|issue| issue.number))
}

fn run_gh(args: &[&str]) -> Result<String, String> {
    let output = Command::new("gh")
        .args(args)
        .output()
        .map_err(|err| format!("failed to invoke `gh {}`: {err}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "`gh {}` exited with {}: {}",
            args.join(" "),
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|err| format!("`gh {}` emitted non-UTF-8 output: {err}", args.join(" ")))
}

fn validate_repo(repo: &str) -> Result<(), String> {
    let Some((owner, name)) = repo.split_once('/') else {
        return Err(format!(
            "invalid `--repo` value `{repo}`: expected `OWNER/REPO`"
        ));
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && !part.contains('/')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if valid_part(owner) && valid_part(name) {
        Ok(())
    } else {
        Err(format!(
            "invalid `--repo` value `{repo}`: expected `OWNER/REPO`"
        ))
    }
}

fn next_non_empty(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("flag `{flag}` requires a non-empty value"))
}

fn path_to_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path `{}`", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_publish_issue_args_and_repo_format() {
        let parsed = parse_publish_issue_args(
            [
                "--repo",
                "adamcavendish/aioduct",
                "--body-file",
                "fuzz-reports/issue-body.md",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(parsed.repo, "adamcavendish/aioduct");
        assert_eq!(parsed.body_file, Path::new("fuzz-reports/issue-body.md"));
        assert_eq!(parsed.label, "fuzz");
        assert_eq!(parsed.title, "Fuzzing failure on scheduled run");

        for bad_repo in ["no-slash", "a/b/c", "/repo", "owner/", "owner/bad repo"] {
            assert!(
                validate_repo(bad_repo).is_err(),
                "expected `{bad_repo}` to be rejected"
            );
        }
    }

    #[test]
    fn parses_open_issue_json_from_gh_cli() {
        assert_eq!(parse_existing_issue_number("[]").unwrap(), None);
        assert_eq!(
            parse_existing_issue_number(r#"[{"number":618},{"number":615}]"#).unwrap(),
            Some(618)
        );
        assert!(parse_existing_issue_number("not-json").is_err());
    }
}
