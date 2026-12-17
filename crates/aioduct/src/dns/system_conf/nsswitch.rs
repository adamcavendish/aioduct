//! Pure Sans-IO parser for Linux `/etc/nsswitch.conf` `hosts:` directives
//! (`nsswitch.conf(5)`).

#![forbid(unsafe_code)]

use crate::dns::config::{LookupSource, push_unique};

/// Parsed `hosts:` configuration extracted from `/etc/nsswitch.conf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedNsswitchHosts {
    /// Ordered lookup sources extracted from `files`, `dns`, and `resolve`.
    pub(crate) lookup_order: Vec<LookupSource>,
}

/// Parses the first `hosts:` database line in `/etc/nsswitch.conf`.
///
/// Returns `None` if no `hosts:` entry is present.
pub(crate) fn parse_nsswitch_hosts(input: &str) -> Option<ParsedNsswitchHosts> {
    let hosts_value = find_hosts_value(input)?;
    let mut result = ParsedNsswitchHosts::default();

    for module in tokenize_nss_modules(&hosts_value) {
        if module.eq_ignore_ascii_case("files") {
            push_unique(&mut result.lookup_order, LookupSource::Files);
        } else if module.eq_ignore_ascii_case("dns") || module.eq_ignore_ascii_case("resolve") {
            push_unique(&mut result.lookup_order, LookupSource::Dns);
        }
    }

    Some(result)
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

/// Extracts module names from the right-hand side of a `hosts:` entry while
/// skipping `[...]` action lists (tolerating whitespace inside brackets and
/// unclosed brackets without panicking).
fn tokenize_nss_modules(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut modules = Vec::new();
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
            idx = start + rel_end + 1;
        } else {
            let start = idx;
            while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() && bytes[idx] != b'[' {
                idx += 1;
            }
            let word = &input[start..idx];
            if !word.is_empty() {
                modules.push(word);
            }
        }
    }

    modules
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

        let reversed = parse_nsswitch_hosts("hosts: dns files").unwrap();
        assert_eq!(
            reversed.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
    }

    #[test]
    fn parses_ubuntu_and_fedora_systemd_resolved_and_ignores_unknown_modules() {
        let ubuntu = parse_nsswitch_hosts(
            "hosts: files mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns myhostname",
        )
        .unwrap();
        assert_eq!(
            ubuntu.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );

        let clean_resolved =
            parse_nsswitch_hosts("hosts: files resolve [!UNAVAIL=return] dns").unwrap();
        assert_eq!(
            clean_resolved.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
    }

    #[test]
    fn supports_spaced_brackets_and_backslash_continuations() {
        let input = "\
hosts: files [NOTFOUND = return] \\
       dns nis custom_mod
";
        let parsed = parse_nsswitch_hosts(input).unwrap();
        assert_eq!(
            parsed.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );
    }

    #[test]
    fn returns_none_when_hosts_missing_and_tolerates_unclosed_bracket() {
        assert!(parse_nsswitch_hosts("passwd: files\ngroup: files\n").is_none());

        let malformed = parse_nsswitch_hosts("hosts: files [NOTFOUND=return").unwrap();
        assert_eq!(malformed.lookup_order, vec![LookupSource::Files]);
    }

    #[test]
    fn first_hosts_line_wins_and_resolve_maps_to_dns() {
        let input = "\
hosts: files [SUCCESS=return NOTFOUND=continue UNAVAIL=continue] dns
hosts: dns files
";
        let parsed = parse_nsswitch_hosts(input).unwrap();
        assert_eq!(
            parsed.lookup_order,
            vec![LookupSource::Files, LookupSource::Dns]
        );

        let resolve_first = parse_nsswitch_hosts("hosts: resolve [!UNAVAIL=return] files").unwrap();
        assert_eq!(
            resolve_first.lookup_order,
            vec![LookupSource::Dns, LookupSource::Files]
        );
    }
}
