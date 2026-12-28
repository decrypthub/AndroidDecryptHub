#!/usr/bin/env bash
# Shared helpers for the pinned third-party fetch scripts. SOURCE this file; do not execute it.
set -euo pipefail

fetch_die() { echo "!! $*" >&2; exit 1; }

fetch_sha256_file() {
  local file="${1:-}"
  [ -n "$file" ] && [ -f "$file" ] || fetch_die "missing file to hash: ${file:-<empty>}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    fetch_die "missing required tool: sha256sum (or shasum)"
  fi
}

fetch_sha256_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print $1}'
  else
    fetch_die "missing required tool: sha256sum (or shasum)"
  fi
}

fetch_require_sha256() { # <label> <value> -> lowercase 64-hex or die
  local label="${1:-SHA-256}" value="${2:-}"
  value="$(printf '%s' "$value" | tr 'A-F' 'a-f')"
  if [ "${#value}" -ne 64 ] || printf '%s' "$value" | grep -Eq '[^0-9a-f]'; then
    fetch_die "$label requires a 64-hex SHA-256 pin (got: ${value:-<empty>})"
  fi
  printf '%s' "$value"
}

fetch_require_commit() { # <label> <value> -> lowercase 40-hex commit or die
  local label="${1:-commit}" value="${2:-}"
  value="$(printf '%s' "$value" | tr 'A-F' 'a-f')"
  if [ "${#value}" -ne 40 ] || printf '%s' "$value" | grep -Eq '[^0-9a-f]'; then
    fetch_die "$label requires a 40-hex git commit SHA (got: ${value:-<empty>})"
  fi
  printf '%s' "$value"
}

fetch_verify_file() { # <label> <file> <expected_sha256>; fails closed on mismatch
  local label="${1:-file}" file="${2:-}" expected actual
  expected="$(fetch_require_sha256 "$label pin" "${3:-}")"
  [ -f "$file" ] || fetch_die "missing $label: $file"
  actual="$(fetch_sha256_file "$file")"
  if [ "$actual" != "$expected" ]; then
    fetch_die "sha256 mismatch for $label ($file): expected $expected got $actual"
  fi
}

fetch_tree_sha256() { # <dir> -> deterministic digest over sorted files (fetch metadata excluded)
  local dir="${1:-}"
  [ -d "$dir" ] || fetch_die "missing directory to hash: ${dir:-<empty>}"
  (
    cd "$dir" || exit 1
    find . -type f ! -name '.adh-fetch-*' ! -name 'QUICKJS_VERSION.txt' -print \
      | LC_ALL=C sort \
      | while IFS= read -r rel; do
          [ -n "$rel" ] || continue
          sum="$(fetch_sha256_file "$rel")" || exit 1
          printf '%s  %s\n' "$sum" "${rel#./}"
        done
  ) | fetch_sha256_stdin
}

fetch_cache_marker() { # <dir> -> prints marker line or nothing
  local dir="${1:-}"
  if [ -f "$dir/.adh-fetch-version" ]; then
    cat "$dir/.adh-fetch-version" 2>/dev/null || true
  fi
}

fetch_check_cached_tree() { # <label> <dir> <expected_tree_or_marker_tree>
  local label="$1" dir="$2" expected="$3" actual
  actual="$(fetch_tree_sha256 "$dir")"
  if [ "$actual" != "$expected" ]; then
    fetch_die "cached $label failed sha256 verification (expected $expected got $actual); re-run with --force to refetch"
  fi
}
