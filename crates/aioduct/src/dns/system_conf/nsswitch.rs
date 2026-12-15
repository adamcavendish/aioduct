//! Pure Sans-IO parser for Linux `/etc/nsswitch.conf` `hosts:` directives
//! (`nsswitch.conf(5)`).

#![forbid(unsafe_code)]

use crate::dns::config::{LookupSource, push_unique};

/// Parsed NSS `[STATUS=ACTION]` clause inside a `hosts:` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NssAction {
    /// Whether the status match is negated (`!STATUS=ACTION`).
    pub(crate) negated: bool,
    /// Lowercase status keyword (`success`, `notfound`, `unavail`, `tryagain`).
    pub(crate) status: String,
    /// Lowercase action keyword (`return`, `continue`, `merge`).
    pub(crate) action: String,
}

/// Parsed `hosts:` configuration extracted from `/etc/nsswitch.conf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedNsswitchHosts {
    /// Ordered lookup sources extracted from `files`, `dns`, and `resolve`.
    pub(crate) lookup_order: Vec<LookupSource>,
    /// Whether the `resolve` (`systemd-resolved`) NSS module is configured.
    pub(crate) systemd_resolved: bool,
    /// Non-standard NSS modules encountered (for example `mdns4_minimal`,
    /// `myhostname`, `nis`, or custom modules).
    pub(crate) unknown_modules: Vec<String>,
    /// Diagnostic notes for non-default `[STATUS=ACTION]` rules attached to
    /// `files` or `dns`.
    pub(crate) unhandled_action_notes: Vec<String>,
}

/// Parses the first `hosts:` database line in `/etc/nsswitch.conf`.
///
/// Returns `None` if no `hosts:` entry is present.
pub(crate) fn parse_nsswitch_hosts(input: &str) -> Option<ParsedNsswitchHosts> {
    let hosts_value = find_hosts_value(input)?;
    let mut result = ParsedNsswitchHosts::default();
    let mut last_module: Option<LastModule> = None;

    for token in tokenize_nss_value(&hosts_value) {
        match token {
            NssToken::Module(name) => {
                let lower = name.to_ascii_lowercase();
                match lower.as_str() {
                    "files" => {
                        push_unique(&mut result.lookup_order, LookupSource::Files);
                        last_module = Some(LastModule::Files);
                    }
                    "dns" => {
                        push_unique(&mut result.lookup_order, LookupSource::Dns);
                        last_module = Some(LastModule::Dns);
                    }
                    "resolve" => {
                        result.systemd_resolved = true;
                        push_unique(&mut result.lookup_order, LookupSource::Dns);
                        last_module = Some(LastModule::Resolve);
                    }
                    _ => {
                        if !result.unknown_modules.contains(&lower) {
                            result.unknown_modules.push(lower);
                        }
                        last_module = Some(LastModule::Other);
                    }
                }
            }
            NssToken::Actions(actions) => {
                if let Some(module @ (LastModule::Files | LastModule::Dns)) = last_module {
                    for action in actions {
                        if is_non_default_action(&action) {
                            let mod_name = match module {
                                LastModule::Files => "files",
                                LastModule::Dns => "dns",
                                _ => continue,
                            };
                            let prefix = if action.negated { "!" } else { "" };
                            let note = format!(
                                "nsswitch `{mod_name}` action [{prefix}{}={}]",
                                action.status, action.action
                            );
                            if !result.unhandled_action_notes.contains(&note) {
                                result.unhandled_action_notes.push(note);
                            }
                        }
                    }
                }
            }
        }
    }

    Some(result)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastModule {
    Files,
    Dns,
    Resolve,
    Other,
}

enum NssToken<'a> {
    Module(&'a str),
    Actions(Vec<NssAction>),
}

/// Finds the first `hosts:` entry, joining backslash-continued physical lines.
fn find_hosts_value(input: &str) -> Option<String> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut logical = String::new();
    let mut continuing = false;

    for raw_line in input.lines() {
        let stripped = raw_line.split('#').next().unwrap_or("");
        let trimmed_end = stripped.trim_end_matches([' ', '\t', '\r']);
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            logical.push_str(without_slash);
            logical.push(' ');
            continuing = true;
            continue;
        }
        logical.push_str(stripped);
        continuing = false;

        if let Some(value) = extract_hosts_line(&logical) {
            return Some(value.to_owned());
        }
        logical.clear();
    }

    if continuing && let Some(value) = extract_hosts_line(&logical) {
        return Some(value.to_owned());
    }
    None
}

fn extract_hosts_line(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (db, rest) = trimmed.split_once(':')?;
    if db.trim().eq_ignore_ascii_case("hosts") {
        Some(rest.trim())
    } else {
        None
    }
}

/// Tokenizes the right-hand side of a `hosts:` entry into modules and `[...]`
/// action lists, tolerating whitespace inside brackets and unclosed brackets.
fn tokenize_nss_value(input: &str) -> Vec<NssToken<'_>> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut idx = 0;

    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        if bytes[idx] == b'[' {
            let start = idx + 1;
            let Some(rel_end) = input[start..].find(']') else {
                // Unclosed bracket: ignore malformed tail without panicking.
                break;
            };
            let inner = &input[start..start + rel_end];
            tokens.push(NssToken::Actions(parse_action_group(inner)));
            idx = start + rel_end + 1;
        } else {
            let start = idx;
            while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'[' {
                idx += 1;
            }
            let word = &input[start..idx];
            if !word.is_empty() {
                tokens.push(NssToken::Module(word));
            }
        }
    }

    tokens
}

/// Parses the contents of a `[...]` NSS action group (handling both
/// `[NOTFOUND=return]` and spaced `[NOTFOUND = return UNAVAIL = continue]`).
fn parse_action_group(inner: &str) -> Vec<NssAction> {
    let mut actions = Vec::new();
    // Normalize whitespace around `=` so `NOTFOUND = return` parses identically
    // to `NOTFOUND=return`.
    let mut pieces = Vec::new();
    let mut iter = inner.split_ascii_whitespace().peekable();
    while let Some(part) = iter.next() {
        if part == "=" {
            if let Some(prev) = pieces.last_mut() {
                let prev: &mut String = prev;
                prev.push('=');
                if let Some(next_part) = iter.next() {
                    prev.push_str(next_part);
                }
            }
        } else if part.ends_with('=') {
            let mut combined = part.to_owned();
            if let Some(next_part) = iter.next() {
                combined.push_str(next_part);
            }
            pieces.push(combined);
        } else if part.starts_with('=') {
            if let Some(prev) = pieces.last_mut() {
                prev.push_str(part);
            }
        } else {
            pieces.push(part.to_owned());
        }
    }

    for piece in pieces {
        let Some((raw_status, raw_action)) = piece.split_once('=') else {
            continue;
        };
        let (negated, status_str) = match raw_status.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, raw_status),
        };
        if status_str.is_empty() || raw_action.is_empty() {
            continue;
        }
        actions.push(NssAction {
            negated,
            status: status_str.to_ascii_lowercase(),
            action: raw_action.to_ascii_lowercase(),
        });
    }

    actions
}

/// Returns `true` when an NSS action alters standard `files`/`dns` fallthrough
/// semantics (default in `nsswitch.conf(5)` is `SUCCESS=return`, everything
/// else `continue`).
fn is_non_default_action(action: &NssAction) -> bool {
    !matches!(
        (
            action.negated,
            action.status.as_str(),
            action.action.as_str(),
        ),
        (false, "success", "return") | (false, "notfound" | "unavail" | "tryagain", "continue")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_files_dns_and_reversed_order() {
        let standard = parse_nsswitch_hosts(
            "\u{feff}\
# /etc/nsswitch.conf
passwd: files
hosts:  files dns
",
        )
        .unwrap();
        assert_eq!(
            standard.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
        assert!(!standard.systemd_resolved);
        assert!(standard.unknown_modules.is_empty());
        assert!(standard.unhandled_action_notes.is_empty());

        let reversed = parse_nsswitch_hosts("hosts: dns files").unwrap();
        assert_eq!(
            reversed.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
    }

    #[test]
    fn parses_ubuntu_and_fedora_systemd_resolved_and_unknown_modules() {
        let ubuntu = parse_nsswitch_hosts(
            "hosts: files mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns myhostname",
        )
        .unwrap();
        assert_eq!(
            ubuntu.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
        assert!(ubuntu.systemd_resolved);
        assert_eq!(
            ubuntu.unknown_modules,
            vec!["mdns4_minimal".to_owned(), "myhostname".to_owned()]
        );
        assert!(ubuntu.unhandled_action_notes.is_empty());

        let clean_resolved =
            parse_nsswitch_hosts("hosts: files resolve [!UNAVAIL=return] dns").unwrap();
        assert!(clean_resolved.systemd_resolved);
        assert!(clean_resolved.unknown_modules.is_empty());
        assert!(clean_resolved.unhandled_action_notes.is_empty());
    }

    #[test]
    fn records_non_default_actions_on_files_and_supports_spaced_brackets_and_continuations() {
        let input = "\
hosts: files [NOTFOUND = return] \\
       dns nis custom_mod
";
        let parsed = parse_nsswitch_hosts(input).unwrap();
        assert_eq!(
            parsed.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
        assert_eq!(
            parsed.unknown_modules,
            vec!["nis".to_owned(), "custom_mod".to_owned()]
        );
        assert_eq!(
            parsed.unhandled_action_notes,
            vec!["nsswitch `files` action [notfound=return]".to_owned()]
        );
    }

    #[test]
    fn returns_none_when_hosts_missing_and_tolerates_unclosed_bracket() {
        assert!(parse_nsswitch_hosts("passwd: files\ngroup: files\n").is_none());

        let malformed = parse_nsswitch_hosts("hosts: files [NOTFOUND=return").unwrap();
        assert_eq!(malformed.lookup_order, vec![LookupSource::Files]);
        assert!(malformed.unknown_modules.is_empty());
    }

    #[test]
    fn default_actions_do_not_produce_unhandled_notes_and_first_hosts_line_wins() {
        let input = "\
hosts: files [SUCCESS=return NOTFOUND=continue UNAVAIL=continue] dns
hosts: dns files
";
        let parsed = parse_nsswitch_hosts(input).unwrap();
        assert_eq!(
            parsed.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
        assert!(parsed.unhandled_action_notes.is_empty());

        let resolve_first = parse_nsswitch_hosts("hosts: resolve [!UNAVAIL=return] files").unwrap();
        assert_eq!(
            resolve_first.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
        assert!(resolve_first.systemd_resolved);
    }
}
