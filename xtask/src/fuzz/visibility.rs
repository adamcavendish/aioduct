use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::layout::{collect_rs_files, rel_path_string};

/// Verify fuzz visibility boundaries across every crate listed in
/// `export_root_files` (e.g. `crates/aioduct/src/__fuzz.rs`).
pub(crate) fn verify_fuzz_visibility(
    repo_root: &Path,
    export_root_files: &[&str],
) -> Result<Vec<String>, String> {
    let mut violations = Vec::new();
    let export_root_set: BTreeSet<&str> = export_root_files.iter().copied().collect();

    for &export_root_rel in export_root_files {
        let export_root_path = repo_root.join(export_root_rel);
        if !export_root_path.is_file() {
            continue;
        }
        let Some(src_dir) = export_root_path.parent() else {
            continue;
        };
        let lib_rs_path = src_dir.join("lib.rs");
        if !lib_rs_path.is_file() {
            continue;
        }

        verify_crate_fuzz_visibility(
            repo_root,
            src_dir,
            &lib_rs_path,
            &export_root_path,
            export_root_rel,
            &export_root_set,
            &mut violations,
        )?;
    }

    Ok(violations)
}

fn verify_crate_fuzz_visibility(
    repo_root: &Path,
    src_dir: &Path,
    lib_rs_path: &Path,
    export_root_path: &Path,
    export_root_rel: &str,
    export_root_set: &BTreeSet<&str>,
    violations: &mut Vec<String>,
) -> Result<(), String> {
    let lib_rs_rel = rel_path_string(repo_root, lib_rs_path)?;
    let lib_rs_src = fs::read_to_string(lib_rs_path)
        .map_err(|err| format!("failed to read `{}`: {err}", lib_rs_path.display()))?;

    // Guardrail 1: `pub mod __fuzz;` (and `pub mod __bench;` if present) must
    // carry both `#[cfg(...feature = "__fuzz"...)]` and `#[doc(hidden)]`.
    verify_hidden_root_module(&lib_rs_src, &lib_rs_rel, "__fuzz", violations);
    verify_hidden_root_module(&lib_rs_src, &lib_rs_rel, "__bench", violations);

    // Collect publicly reachable module paths and files starting at `lib.rs`.
    let mut public_mod_paths: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut public_mod_files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    walk_public_modules(
        repo_root,
        lib_rs_path,
        &[],
        &mut public_mod_paths,
        &mut public_mod_files,
    )?;

    // Check Guardrails 2 (public files), 3, 4, and 5 across publicly reachable modules.
    for (file_rel, mod_path) in &public_mod_files {
        let abs_path = repo_root.join(file_rel);
        let content = fs::read_to_string(&abs_path)
            .map_err(|err| format!("failed to read `{}`: {err}", abs_path.display()))?;
        let items = parse_top_level_items(&content);

        // Guardrail 5: no inner `#![...allow(...missing_docs...)...]` on public modules.
        for inner_attr in &items.inner_attrs {
            if attr_allows_missing_docs(inner_attr) {
                violations.push(format!(
                    "publicly reachable module `{file_rel}` has module-level `allow(missing_docs)` attribute `{inner_attr}`"
                ));
            }
        }

        // Guardrail 2 (public scope): no `pub mod *fuzz*` except `lib.rs`'s `__fuzz`.
        for m in &items.pub_mods {
            if m.name.contains("fuzz") && !(mod_path.is_empty() && m.name == "__fuzz") {
                violations.push(format!(
                    "publicly reachable module `{file_rel}` exposes fuzz module `pub mod {}`",
                    m.name
                ));
            }
        }

        // Guardrails 3 & 4: no glob `pub use ...::*;` and no `pub use` referencing fuzz modules.
        for u in &items.pub_uses {
            for segments in expand_use_paths(&u.body) {
                if segments.last().map(String::as_str) == Some("*") {
                    violations.push(format!(
                        "publicly reachable module `{file_rel}` contains glob re-export `pub use {}`",
                        segments.join("::")
                    ));
                }
                if segments.iter().any(|seg| {
                    seg == "__fuzz" || seg == "fuzz_shim" || seg.contains("fuzz_harness")
                }) {
                    violations.push(format!(
                        "publicly reachable module `{file_rel}` re-exports fuzz path `{}`",
                        segments.join("::")
                    ));
                }
            }
        }
    }

    // Guardrail 2 (crate-wide non-fuzz files): forbid external `pub mod *fuzz*;`
    // and require inline `pub mod *fuzz* {` to be gated with `feature = "__fuzz"`.
    let mut crate_rs_files = Vec::new();
    collect_rs_files(src_dir, &mut crate_rs_files)?;
    crate_rs_files.sort();
    for path in crate_rs_files {
        let rel = rel_path_string(repo_root, &path)?;
        if export_root_set.contains(rel.as_str()) {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if file_name.contains("fuzz") {
            continue;
        }
        // Public files are already checked strictly above.
        if public_mod_files.contains_key(&rel) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .map_err(|err| format!("failed to read `{}`: {err}", path.display()))?;
        let items = parse_top_level_items(&content);
        for m in &items.pub_mods {
            if !m.name.contains("fuzz") {
                continue;
            }
            if !m.is_inline {
                violations.push(format!(
                    "module `{rel}` exposes external fuzz module `pub mod {};` (use `pub(crate) mod`)",
                    m.name
                ));
            } else if !attrs_gate_on_feature(&m.attrs, "__fuzz") {
                violations.push(format!(
                    "module `{rel}` has inline `pub mod {} {{ ... }}` without `#[cfg(...feature = \"__fuzz\"...)]`",
                    m.name
                ));
            }
        }
    }

    // Guardrail 6: `__fuzz.rs` must only re-export from private/non-public module
    // namespaces (or already-public root items when referencing `crate::Ident`).
    let export_src = fs::read_to_string(export_root_path)
        .map_err(|err| format!("failed to read `{}`: {err}", export_root_path.display()))?;
    let lib_public_root_items = collect_public_root_items(&lib_rs_src);
    for use_body in collect_all_pub_use_bodies(&export_src) {
        let Some(rest) = use_body.strip_prefix("crate::") else {
            continue;
        };
        for segments in expand_use_paths(rest) {
            if segments.len() >= 2 {
                let owner_mod = &segments[..segments.len() - 1];
                if public_mod_paths.contains(owner_mod) {
                    violations.push(format!(
                        "`{export_root_rel}` re-exports `{}` from publicly reachable module `{}`",
                        segments.join("::"),
                        owner_mod.join("::")
                    ));
                }
            } else if let Some(ident) = segments.first()
                && ident != "*"
                && !lib_public_root_items.contains(ident.as_str())
            {
                violations.push(format!(
                    "`{export_root_rel}` re-exports root item `crate::{ident}` that is not already public in `{lib_rs_rel}`"
                ));
            }
        }
    }

    Ok(())
}

fn verify_hidden_root_module(
    lib_rs_src: &str,
    lib_rs_rel: &str,
    mod_name: &str,
    violations: &mut Vec<String>,
) {
    let items = parse_top_level_items(lib_rs_src);
    let matches: Vec<&ModDecl> = items
        .pub_mods
        .iter()
        .filter(|m| m.name == mod_name)
        .collect();
    if mod_name == "__fuzz" && matches.is_empty() {
        violations.push(format!(
            "`{lib_rs_rel}` is missing `#[cfg(feature = \"__fuzz\")] #[doc(hidden)] pub mod __fuzz;`"
        ));
        return;
    }
    for m in matches {
        if !attrs_gate_on_feature(&m.attrs, mod_name) {
            violations.push(format!(
                "`{lib_rs_rel}` declares `pub mod {mod_name}` without `#[cfg(...feature = \"{mod_name}\"...)]`"
            ));
        }
        if !attrs_have_doc_hidden(&m.attrs) {
            violations.push(format!(
                "`{lib_rs_rel}` declares `pub mod {mod_name}` without `#[doc(hidden)]`"
            ));
        }
    }
}

fn walk_public_modules(
    repo_root: &Path,
    file_path: &Path,
    mod_path: &[String],
    public_mod_paths: &mut BTreeSet<Vec<String>>,
    public_mod_files: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), String> {
    let rel = rel_path_string(repo_root, file_path)?;
    if public_mod_files.contains_key(&rel) {
        return Ok(());
    }
    public_mod_files.insert(rel, mod_path.to_vec());

    let content = fs::read_to_string(file_path)
        .map_err(|err| format!("failed to read `{}`: {err}", file_path.display()))?;
    let items = parse_top_level_items(&content);
    let child_dir = module_child_dir(file_path);

    for m in &items.pub_mods {
        if m.is_inline || m.name == "__fuzz" || m.name == "__bench" {
            continue;
        }
        let mut child_path = mod_path.to_vec();
        child_path.push(m.name.clone());
        public_mod_paths.insert(child_path.clone());

        if let Some(child_file) = resolve_child_mod_file(&child_dir, &m.name) {
            walk_public_modules(
                repo_root,
                &child_file,
                &child_path,
                public_mod_paths,
                public_mod_files,
            )?;
        }
    }

    Ok(())
}

fn module_child_dir(file_path: &Path) -> PathBuf {
    let file_name = file_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    let parent = file_path.parent().unwrap_or_else(|| Path::new("."));
    if matches!(file_name, "lib.rs" | "main.rs" | "mod.rs") {
        parent.to_path_buf()
    } else {
        let stem = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(file_name);
        parent.join(stem)
    }
}

fn resolve_child_mod_file(child_dir: &Path, mod_name: &str) -> Option<PathBuf> {
    let direct = child_dir.join(format!("{mod_name}.rs"));
    if direct.is_file() {
        return Some(direct);
    }
    let nested = child_dir.join(mod_name).join("mod.rs");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

#[derive(Debug, Default)]
struct TopLevelItems {
    inner_attrs: Vec<String>,
    pub_mods: Vec<ModDecl>,
    pub_uses: Vec<UseDecl>,
}

#[derive(Debug)]
struct ModDecl {
    name: String,
    is_inline: bool,
    attrs: Vec<String>,
}

#[derive(Debug)]
struct UseDecl {
    body: String,
}

fn parse_top_level_items(src: &str) -> TopLevelItems {
    let cleaned = strip_comments_preserving_strings(src);
    let bytes = cleaned.as_bytes();
    let mut items = TopLevelItems::default();
    let mut pending_attrs: Vec<String> = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#'
            && bytes.get(i + 1) == Some(&b'!')
            && let Some((attr, next)) = read_bracketed_attr(&cleaned, i)
        {
            if brace_depth == 0 {
                items.inner_attrs.push(attr);
            }
            i = next;
            continue;
        }
        if b == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some((attr, next)) = read_bracketed_attr(&cleaned, i)
        {
            if brace_depth == 0 {
                pending_attrs.push(attr);
            }
            i = next;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            pending_attrs.clear();
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            pending_attrs.clear();
            i += 1;
            continue;
        }
        if b == b';' {
            pending_attrs.clear();
            i += 1;
            continue;
        }
        if b == b'r'
            && let Some(next) = skip_raw_string_bytes(bytes, i)
        {
            i = next;
            continue;
        }
        if b == b'"' {
            i = skip_normal_string_bytes(bytes, i);
            continue;
        }
        if b == b'\''
            && let Some(next) = skip_char_literal_bytes(bytes, i)
        {
            i = next;
            continue;
        }

        if brace_depth == 0
            && let Some(rest) = cleaned.get(i..)
            && let Some(after_pub) = consume_plain_pub_keyword(rest)
        {
            let after_ws = after_pub.trim_start();
            if let Some(after_mod) = consume_keyword(after_ws, "mod") {
                let name_start = after_mod.trim_start();
                let name = read_ident(name_start);
                if !name.is_empty() {
                    let tail = name_start[name.len()..].trim_start();
                    let is_inline = tail.starts_with('{');
                    let is_external = tail.starts_with(';');
                    if is_inline || is_external {
                        items.pub_mods.push(ModDecl {
                            name: name.to_owned(),
                            is_inline,
                            attrs: std::mem::take(&mut pending_attrs),
                        });
                    }
                    let offset_to_tail = cleaned.len() - tail.len();
                    i = offset_to_tail;
                    if is_inline {
                        brace_depth += 1;
                        i += 1;
                    } else if is_external {
                        i += 1;
                    }
                    pending_attrs.clear();
                    continue;
                }
            } else if let Some(after_use) = consume_keyword(after_ws, "use") {
                let body_start = cleaned.len() - after_use.len();
                let end = find_stmt_semicolon(&cleaned, body_start);
                let body = cleaned[body_start..end].trim().to_owned();
                if !body.is_empty() {
                    items.pub_uses.push(UseDecl { body });
                }
                i = (end + 1).min(bytes.len());
                pending_attrs.clear();
                continue;
            }
        }

        // Advance past non-attribute tokens while keeping `pending_attrs` only
        // when immediately followed by the item declaration (attributes bind to
        // the next item; clear on unrelated tokens).
        if is_ident_start(b) {
            let ident_end = i + read_ident(&cleaned[i..]).len();
            i = ident_end;
            pending_attrs.clear();
        } else {
            i += 1;
            pending_attrs.clear();
        }
    }

    items
}

fn collect_all_pub_use_bodies(src: &str) -> Vec<String> {
    let cleaned = strip_comments_preserving_strings(src);
    let bytes = cleaned.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'r'
            && let Some(next) = skip_raw_string_bytes(bytes, i)
        {
            i = next;
            continue;
        }
        if b == b'"' {
            i = skip_normal_string_bytes(bytes, i);
            continue;
        }
        if b == b'\''
            && let Some(next) = skip_char_literal_bytes(bytes, i)
        {
            i = next;
            continue;
        }
        if let Some(rest) = cleaned.get(i..)
            && let Some(after_pub) = consume_plain_pub_keyword(rest)
            && let Some(after_use) = consume_keyword(after_pub.trim_start(), "use")
            && (i == 0
                || (!is_ident_cont(bytes[i - 1]) && bytes[i - 1] != b'.' && bytes[i - 1] != b':'))
        {
            let body_start = cleaned.len() - after_use.len();
            let end = find_stmt_semicolon(&cleaned, body_start);
            let body = cleaned[body_start..end].trim().to_owned();
            if !body.is_empty() {
                out.push(body);
            }
            i = (end + 1).min(bytes.len());
            continue;
        }
        i += 1;
    }

    out
}

fn collect_public_root_items(lib_rs_src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let items = parse_top_level_items(lib_rs_src);
    for u in &items.pub_uses {
        for segments in expand_use_paths(&u.body) {
            if let Some(last) = segments.last()
                && last != "*"
            {
                out.insert(last.clone());
            }
        }
    }

    let cleaned = strip_comments_preserving_strings(lib_rs_src);
    let bytes = cleaned.as_bytes();
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b'"' {
            i = skip_normal_string_bytes(bytes, i);
            continue;
        }
        if brace_depth == 0
            && let Some(rest) = cleaned.get(i..)
            && let Some(after_pub) = consume_plain_pub_keyword(rest)
        {
            let after_ws = after_pub.trim_start();
            for kw in ["struct", "enum", "trait", "type", "fn", "const", "static"] {
                if let Some(after_kw) = consume_keyword(after_ws, kw) {
                    let name = read_ident(after_kw.trim_start());
                    if !name.is_empty() {
                        out.insert(name.to_owned());
                    }
                }
            }
        }
        i += 1;
    }

    out
}

fn expand_use_paths(expr: &str) -> Vec<Vec<String>> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Handle grouped `{ ... }` recursively so nested groups expand accurately.
    if let Some(open_idx) = trimmed.find('{') {
        let prefix_str = trimmed[..open_idx].trim().trim_end_matches("::");
        let prefix: Vec<String> = prefix_str
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let Some(close_idx) = find_matching_brace(trimmed, open_idx) else {
            return Vec::new();
        };
        let inner = &trimmed[open_idx + 1..close_idx];
        let mut results = Vec::new();
        for part in split_top_level_commas(inner) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if part == "self" {
                if !prefix.is_empty() {
                    results.push(prefix.clone());
                }
                continue;
            }
            if let Some(alias_name) = part.split_once(" as ").map(|(_, a)| a.trim())
                && part.starts_with("self ")
            {
                let mut path = prefix.clone();
                if let Some(last) = path.last_mut() {
                    let _ = alias_name;
                    let _ = last;
                }
                if !prefix.is_empty() {
                    results.push(prefix.clone());
                }
                continue;
            }
            for sub in expand_use_paths(part) {
                let mut full = prefix.clone();
                full.extend(sub);
                results.push(full);
            }
        }
        return results;
    }

    // Single path (optionally with `as Alias`).
    let path_part = trimmed
        .split_once(" as ")
        .map_or(trimmed, |(p, _)| p)
        .trim();
    let segments: Vec<String> = path_part
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if segments.is_empty() {
        Vec::new()
    } else {
        vec![segments]
    }
}

fn find_matching_brace(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn attrs_gate_on_feature(attrs: &[String], feature: &str) -> bool {
    let needle_double = format!("feature = \"{feature}\"");
    let needle_compact = format!("feature=\"{feature}\"");
    attrs.iter().any(|attr| {
        let compact = attr.replace(' ', "");
        attr.contains("cfg")
            && (attr.contains(&needle_double) || compact.contains(&needle_compact.replace(' ', "")))
    })
}

fn attrs_have_doc_hidden(attrs: &[String]) -> bool {
    attrs.iter().any(|attr| {
        let compact = attr.replace([' ', '\t', '\n', '\r'], "");
        compact.contains("doc(hidden)")
    })
}

fn attr_allows_missing_docs(attr: &str) -> bool {
    let compact = attr.replace([' ', '\t', '\n', '\r'], "");
    compact.contains("allow(") && compact.contains("missing_docs")
}

fn consume_plain_pub_keyword(s: &str) -> Option<&str> {
    let after_pub = consume_keyword(s, "pub")?;
    let trimmed = after_pub.trim_start();
    if trimmed.starts_with('(') {
        return None;
    }
    Some(after_pub)
}

fn consume_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
        None
    } else {
        Some(rest)
    }
}

fn read_ident(s: &str) -> &str {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return "";
    };
    if !is_ident_start(first) {
        return "";
    }
    let mut end = 1usize;
    while end < bytes.len() && is_ident_cont(bytes[end]) {
        end += 1;
    }
    &s[..end]
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn read_bracketed_attr(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let open = src[start..].find('[')? + start;
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'r'
            && let Some(next) = skip_raw_string_bytes(bytes, i)
        {
            i = next;
            continue;
        }
        if b == b'"' {
            i = skip_normal_string_bytes(bytes, i);
            continue;
        }
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth -= 1;
            if depth == 0 {
                return Some((src[start..=i].to_owned(), i + 1));
            }
        }
        i += 1;
    }
    None
}

fn find_stmt_semicolon(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            i = skip_normal_string_bytes(bytes, i);
            continue;
        }
        if b == b';' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn strip_comments_preserving_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                i += 2;
            } else {
                if b == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'r'
            && let Some(end) = skip_raw_string_bytes(bytes, i)
        {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if b == b'"' {
            let end = skip_normal_string_bytes(bytes, i);
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if b == b'\''
            && let Some(end) = skip_char_literal_bytes(bytes, i)
        {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn skip_normal_string_bytes(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    bytes.len()
}

fn skip_raw_string_bytes(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

fn skip_char_literal_bytes(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start + 1) == Some(&b'\\') {
        let mut i = start + 2;
        while i < bytes.len() && i <= start + 10 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            i += 1;
        }
        None
    } else if bytes.get(start + 2) == Some(&b'\'') {
        Some(start + 3)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::TempDirGuard;
    use super::super::layout::EXPORT_ROOT_FILES;
    use super::*;

    fn write_file(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn base_fixture(guard: &TempDirGuard) -> PathBuf {
        let root = guard.path().to_path_buf();
        write_file(
            &root,
            "crates/demo/src/lib.rs",
            "\
pub mod public_api;
mod secret;
pub use public_api::PublicItem;
#[cfg(feature = \"__fuzz\")]
#[doc(hidden)]
pub mod __fuzz;
",
        );
        write_file(
            &root,
            "crates/demo/src/public_api.rs",
            "pub struct PublicItem;\n",
        );
        write_file(
            &root,
            "crates/demo/src/secret.rs",
            "#![cfg_attr(feature = \"__fuzz\", allow(missing_docs))]\npub struct Hidden;\n",
        );
        write_file(
            &root,
            "crates/demo/src/__fuzz.rs",
            "pub use crate::PublicItem;\npub use crate::secret::Hidden;\n",
        );
        root
    }

    #[test]
    fn real_repo_satisfies_fuzz_visibility_guardrails() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let violations = verify_fuzz_visibility(&repo_root, EXPORT_ROOT_FILES).unwrap();
        assert!(
            violations.is_empty(),
            "fuzz visibility violations:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn rejects_ungated_or_undoc_hidden_fuzz_root_module() {
        let guard = TempDirGuard::create("fuzz-vis-root").unwrap();
        let root = base_fixture(&guard);
        write_file(
            &root,
            "crates/demo/src/lib.rs",
            "pub mod public_api;\nmod secret;\npub use public_api::PublicItem;\npub mod __fuzz;\n",
        );
        let violations = verify_fuzz_visibility(&root, &["crates/demo/src/__fuzz.rs"]).unwrap();
        let joined = violations.join("\n");
        assert!(joined.contains("feature = \"__fuzz\""), "{joined}");
        assert!(joined.contains("#[doc(hidden)]"), "{joined}");
    }

    #[test]
    fn rejects_public_mod_glob_reexport_and_fuzz_reexport() {
        let guard = TempDirGuard::create("fuzz-vis-reexport").unwrap();
        let root = base_fixture(&guard);
        write_file(
            &root,
            "crates/demo/src/public_api.rs",
            "pub struct PublicItem;\npub use crate::secret::*;\npub use crate::secret::fuzz_shim;\n",
        );
        let violations = verify_fuzz_visibility(&root, &["crates/demo/src/__fuzz.rs"]).unwrap();
        let joined = violations.join("\n");
        assert!(joined.contains("glob re-export"), "{joined}");
        assert!(joined.contains("re-exports fuzz path"), "{joined}");
    }

    #[test]
    fn rejects_pub_fuzz_submodules_and_ungated_inline_fuzz_mod() {
        let guard = TempDirGuard::create("fuzz-vis-submod").unwrap();
        let root = base_fixture(&guard);
        write_file(
            &root,
            "crates/demo/src/public_api.rs",
            "pub struct PublicItem;\npub mod fuzz_helper;\n",
        );
        write_file(
            &root,
            "crates/demo/src/secret.rs",
            "pub mod fuzz_shim;\npub mod fuzz_access {\n    pub fn f() {}\n}\n",
        );
        let violations = verify_fuzz_visibility(&root, &["crates/demo/src/__fuzz.rs"]).unwrap();
        let joined = violations.join("\n");
        assert!(
            joined.contains("exposes fuzz module `pub mod fuzz_helper`"),
            "{joined}"
        );
        assert!(
            joined.contains("external fuzz module `pub mod fuzz_shim;`"),
            "{joined}"
        );
        assert!(
            joined.contains("inline `pub mod fuzz_access { ... }`"),
            "{joined}"
        );
    }

    #[test]
    fn rejects_inner_allow_missing_docs_on_public_module_only() {
        let guard = TempDirGuard::create("fuzz-vis-docs").unwrap();
        let root = base_fixture(&guard);
        write_file(
            &root,
            "crates/demo/src/public_api.rs",
            "#![cfg_attr(feature = \"__fuzz\", allow(missing_docs))]\npub struct PublicItem;\n",
        );
        let violations = verify_fuzz_visibility(&root, &["crates/demo/src/__fuzz.rs"]).unwrap();
        let joined = violations.join("\n");
        assert!(
            joined.contains("publicly reachable module `crates/demo/src/public_api.rs`"),
            "{joined}"
        );
        assert!(!joined.contains("crates/demo/src/secret.rs"), "{joined}");
    }

    #[test]
    fn rejects_fuzz_export_directly_from_public_module_namespace() {
        let guard = TempDirGuard::create("fuzz-vis-export-ns").unwrap();
        let root = base_fixture(&guard);
        write_file(
            &root,
            "crates/demo/src/__fuzz.rs",
            "pub use crate::public_api::PrivateThing;\npub use crate::SecretRoot;\n",
        );
        let violations = verify_fuzz_visibility(&root, &["crates/demo/src/__fuzz.rs"]).unwrap();
        let joined = violations.join("\n");
        assert!(
            joined.contains("publicly reachable module `public_api`"),
            "{joined}"
        );
        assert!(joined.contains("crate::SecretRoot"), "{joined}");
    }
}
