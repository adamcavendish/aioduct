#!/usr/bin/env bash
set -euo pipefail

# Compile-check each aioduct snippet against the current API.
# Snippets that share an identical aioduct feature set are checked together as
# multiple [[bin]] targets in one generated crate to avoid redundant Cargo
# invocations while keeping every snippet compiled independently.
# Usage: ./scripts/check-snippets.sh [--verbose]

VERBOSE=false
if [[ "${1:-}" == "--verbose" || "${1:-}" == "-v" ]]; then
    VERBOSE=true
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SNIPPETS_DIR="$WORKSPACE_ROOT/site/snippets"
STAGING_DIR="$WORKSPACE_ROOT/target/snippet-check"
SHARED_TARGET_DIR="${CARGO_TARGET_DIR:-$WORKSPACE_ROOT/target}"
AIODUCT_PATH="$WORKSPACE_ROOT/crates/aioduct"

# Given a crate name, echo its Cargo.toml dependency line (if known)
dep_for_crate() {
    case "$1" in
        serde_json)      echo 'serde_json = "1"' ;;
        serde)           echo 'serde = "1"' ;;
        base64)          echo 'base64 = "0.23"' ;;
        smol)            echo 'smol = "2"' ;;
        url)             echo 'url = "2"' ;;
        serde_urlencoded) echo 'serde_urlencoded = "0.7"' ;;
        tokio)           echo 'tokio = { version = "1", features = ["macros", "rt-multi-thread"] }' ;;
        http)            echo 'http = "1"' ;;
        *)               return 1 ;;
    esac
}

# List of all known extra crate names (space-separated)
KNOWN_EXTRA_CRATES="serde_json serde base64 smol url serde_urlencoded tokio http"

pass=0
fail=0
skip=0
failed_names=()

# Verify that a standalone HTTP/3 path consumer resolves only crates.io
# `quinn-proto` + `quinn-udp` (and never pulls in the `quinn` runtime crate).
quinn_proto_sources() {
    awk '/^\[\[package\]\]/ { name = "" }
         /^name = "(quinn-proto|quinn-udp)"$/ { name = $3 }
         name && /^source = / { print name, $3 }' "$1" | sort -u
}

check_http3_lock() {
    if grep -q '^name = "quinn"$' "$1"; then
        echo "error: the standalone HTTP/3 snippet unexpectedly resolved the quinn runtime crate"
        return 1
    fi
    diff -u <(quinn_proto_sources "$WORKSPACE_ROOT/Cargo.lock") <(quinn_proto_sources "$1") || {
        echo "error: the standalone HTTP/3 snippet resolved different quinn-proto/quinn-udp sources"
        return 1
    }
}

normalize_features() {
    echo "$1" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | sort -u | tr '\n' ',' | sed 's/,$//'
}

collect_extra_deps_for_snippet() {
    local snippet="$1"
    local crate dep

    while IFS= read -r crate; do
        case "$crate" in
            aioduct|std|core|alloc) continue ;;
            *)
                if dep=$(dep_for_crate "$crate" 2>/dev/null); then
                    printf '%s\n' "$dep"
                fi
                ;;
        esac
    done < <(sed -n 's/^[[:space:]]*use[[:space:]]\{1,\}\([a-zA-Z0-9_]\{1,\}\)::.*/\1/p' "$snippet" | sort -u)

    for crate in $KNOWN_EXTRA_CRATES; do
        if grep -qE "[[:space:](:<,]${crate}::" "$snippet"; then
            if dep=$(dep_for_crate "$crate" 2>/dev/null); then
                printf '%s\n' "$dep"
            fi
        fi
    done

    if grep -q '#\[tokio::main\]' "$snippet"; then
        dep_for_crate tokio
    fi
    if grep -q 'smol::block_on' "$snippet"; then
        dep_for_crate smol
    fi
}

check_group() {
    local features="$1"
    shift
    local group_snippets=("$@")
    local group_slug="${features//,/-}"
    local proj_dir="$STAGING_DIR/group-$group_slug"

    rm -rf "$proj_dir"
    mkdir -p "$proj_dir/src/bin"

    local quoted_features
    quoted_features=$(echo "$features" | tr ',' '\n' | sed 's/.*/"&"/' | tr '\n' ',' | sed 's/,$//;s/,/, /g')

    local extra_deps=()
    local dep
    while IFS= read -r dep; do
        [[ -n "$dep" ]] && extra_deps+=("$dep")
    done < <(
        for snippet in "${group_snippets[@]}"; do
            collect_extra_deps_for_snippet "$snippet"
        done | sort -u
    )

    local cargo_toml="$proj_dir/Cargo.toml"
    {
        echo '[workspace]'
        echo ''
        echo '[package]'
        echo "name = \"snippet-group-${group_slug//_/-}\""
        echo 'version = "0.0.0"'
        echo 'edition = "2021"'
        echo 'publish = false'
        echo ''
        echo '[dependencies]'
        echo "aioduct = { path = \"$AIODUCT_PATH\", features = [$quoted_features] }"
        if [[ ${#extra_deps[@]} -gt 0 ]]; then
            printf '%s\n' "${extra_deps[@]}"
        fi
        for snippet in "${group_snippets[@]}"; do
            local name
            name="$(basename "$snippet" .rs)"
            cp "$snippet" "$proj_dir/src/bin/${name}.rs"
            echo ''
            echo '[[bin]]'
            echo "name = \"${name}\""
            echo "path = \"src/bin/${name}.rs\""
        done
    } > "$cargo_toml"

    # Keep the HTTP/3 check resolving standalone without inheriting workspace Cargo.lock
    # so check_http3_lock verifies that path consumers resolve only crates.io
    # quinn-proto/quinn-udp without pulling in the quinn runtime crate.
    if [[ ",$features," != *,http3,* ]]; then
        cp "$WORKSPACE_ROOT/Cargo.lock" "$proj_dir/Cargo.lock"
    fi

    local output
    if output=$(cargo check --bins --color never --manifest-path "$cargo_toml" \
                   --target-dir "$SHARED_TARGET_DIR" 2>&1) &&
       { [[ ",$features," != *,http3,* ]] || output=$(check_http3_lock "$proj_dir/Cargo.lock" 2>&1); }; then
        for snippet in "${group_snippets[@]}"; do
            local name
            name="$(basename "$snippet" .rs)"
            if $VERBOSE; then
                echo "  OK   $name  (features: $features)"
            fi
            ((pass++)) || true
        done
    else
        for snippet in "${group_snippets[@]}"; do
            local name
            name="$(basename "$snippet" .rs)"
            echo "  FAIL $name  (features: $features)"
            failed_names+=("$name")
            ((fail++)) || true
        done
        if $VERBOSE; then
            printf '%s\n' "$output"
        else
            printf '%s\n' "$output" | grep -E 'error(\[|:)' | sed 's/^/    /' || true
        fi
    fi
}

main() {
    local snippets=()
    local snippet
    while IFS= read -r snippet; do
        snippets+=("$snippet")
    done < <(find "$SNIPPETS_DIR" -name '*_aioduct.rs' -type f | sort)
    if [[ ${#snippets[@]} -eq 0 ]]; then
        echo "No snippets found in $SNIPPETS_DIR"
        exit 1
    fi

    # Collect (normalized_features, snippet_path) pairs and sort by feature key
    # without relying on Bash 4+ associative arrays (macOS ships Bash 3.2).
    local keyed=()
    local raw_features norm_features name
    for snippet in "${snippets[@]}"; do
        name="$(basename "$snippet" .rs)"
        raw_features=$(sed -n 's/^\/\/ features:[[:space:]]*//p' "$snippet" | head -1)
        if [[ -z "$raw_features" ]]; then
            echo "  SKIP $name: no features header"
            ((skip++)) || true
            continue
        fi
        norm_features="$(normalize_features "$raw_features")"
        keyed+=("${norm_features}"$'\t'"${snippet}")
    done

    local sorted_keyed=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && sorted_keyed+=("$line")
    done < <(printf '%s\n' "${keyed[@]}" | sort)

    echo "Checking ${#sorted_keyed[@]} snippets..."
    echo ""

    local current_features=""
    local current_group=()
    local f s
    for line in "${sorted_keyed[@]}"; do
        f="${line%%$'\t'*}"
        s="${line#*$'\t'}"
        if [[ "$f" != "$current_features" ]]; then
            if [[ ${#current_group[@]} -gt 0 ]]; then
                check_group "$current_features" "${current_group[@]}"
            fi
            current_features="$f"
            current_group=("$s")
        else
            current_group+=("$s")
        fi
    done
    if [[ ${#current_group[@]} -gt 0 ]]; then
        check_group "$current_features" "${current_group[@]}"
    fi

    echo ""
    echo "── Results ──"
    echo "  Passed:  $pass"
    echo "  Failed:  $fail"

    if [[ $fail -gt 0 ]]; then
        echo ""
        echo "Failed snippets:"
        for name in "${failed_names[@]}"; do
            echo "  - $name"
        done
        exit 1
    fi
}

main
