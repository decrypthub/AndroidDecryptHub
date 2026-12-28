#!/usr/bin/env bash
# Fetch QuickJS-ng (MIT, pure C11) — optional in-process bounded JS script evaluator for libadh_agent.so.
#
# Only the minimal core engine files (no libc/os/filesystem/subprocess modules) are staged into
# gitignored agent/third_party/quickjs/. When absent, libadh_agent.so still builds cleanly and
# script_eval reports available=false.
#
# Default versions are SHA-256 pinned (tarball and staged-tree digest). A different
# QUICKJS_VERSION requires QUICKJS_SHA256. The cache records version + pin and is verified before
# reuse; a download checksum mismatch aborts before extraction.
#
# Usage: tools/fetch_quickjs.sh [--force]
# Env:
#   QUICKJS_VERSION   default 0.10.1 (pinned)
#   QUICKJS_URL       override tarball URL
#   QUICKJS_SHA256    required SHA-256 pin for an unpinned version (or custom mirror/artifact)
#   ADH_QUICKJS_DIR   parent of the quickjs cache directory
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v cygpath >/dev/null 2>&1; then ROOT="$(cygpath -m "$ROOT")"; fi
source "$ROOT/tools/lib/fetch_common.sh"
TP="${ADH_QUICKJS_DIR:-$ROOT/agent/third_party}/quickjs"
VER="${QUICKJS_VERSION:-0.10.1}"
FORCE=0
usage() { sed -n '2,17p' "$0"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "!! unknown argument: $1" >&2; exit 1 ;;
  esac
done

KNOWN_SHA=""
KNOWN_TREE=""
case "$VER" in
  0.10.1)
    KNOWN_SHA="4e917eea3bb6051a0551fdd3aac45199ff705fa08920c15b824a08c5fbb032e4"
    KNOWN_TREE="0ce6f45d71b8cf9d1c21f535d4f1eadfe7a888c71953e4d09be47fe667d951be"
    ;;
esac
if [ -n "${QUICKJS_SHA256:-}" ]; then
  SHA="$(fetch_require_sha256 QUICKJS_SHA256 "$QUICKJS_SHA256")"
  if [ "$SHA" = "$KNOWN_SHA" ]; then PINNED_TREE="$KNOWN_TREE"; else PINNED_TREE=""; fi
else
  [ -n "$KNOWN_SHA" ] || fetch_die "QuickJS-ng version '$VER' is not pinned; set QUICKJS_SHA256=<sha256> (and optionally QUICKJS_URL) to fetch it"
  SHA="$KNOWN_SHA"
  PINNED_TREE="$KNOWN_TREE"
fi
URL="${QUICKJS_URL:-https://github.com/quickjs-ng/quickjs/archive/refs/tags/v${VER}.tar.gz}"

USE_CACHE=0
if [ "$FORCE" -ne 1 ]; then
  MARKER="$(fetch_cache_marker "$TP")"
  if [ -n "$MARKER" ]; then
    case "$MARKER" in
      "quickjs $VER $SHA "*)
        CACHE_PREFIX="quickjs $VER $SHA "
        CACHE_TREE="${MARKER#"$CACHE_PREFIX"}"
        if [ -n "$PINNED_TREE" ] && [ "$CACHE_TREE" != "$PINNED_TREE" ]; then
          fetch_die "cached QuickJS-ng tree marker does not match the pinned tree for $VER (got $CACHE_TREE); re-run with --force to refetch"
        fi
        if [ -f "$TP/quickjs.c" ] && [ -f "$TP/quickjs.h" ] && [ -f "$TP/cutils.c" ]; then
          fetch_check_cached_tree "QuickJS-ng $VER" "$TP" "$CACHE_TREE"
          USE_CACHE=1
        else
          echo ">> cached QuickJS-ng is incomplete; re-fetching"
        fi
        ;;
      *)
        echo ">> cached QuickJS-ng marker is for another version/pin; re-fetching $VER"
        ;;
    esac
  elif [ -e "$TP" ]; then
    echo ">> cached QuickJS-ng has no version/checksum marker; re-fetching $VER"
  fi
fi

if [ "$USE_CACHE" -eq 1 ]; then
  echo ">> QuickJS-ng already present and verified ($TP)"
  echo ">> done. QuickJS-ng $VER"
  exit 0
fi

command -v curl >/dev/null 2>&1 || fetch_die "missing required tool: curl"
command -v tar >/dev/null 2>&1 || fetch_die "missing required tool: tar"
echo ">> downloading QuickJS-ng v${VER}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --max-time 180 -o "$tmp/qjs.tar.gz" "$URL" || fetch_die "QuickJS-ng download failed"
fetch_verify_file "QuickJS-ng $VER tarball" "$tmp/qjs.tar.gz" "$SHA"
tar -xzf "$tmp/qjs.tar.gz" -C "$tmp" || fetch_die "could not extract QuickJS-ng archive"
SRC="$(find "$tmp" -maxdepth 2 -name quickjs.c -printf '%h\n' 2>/dev/null | head -1 || true)"
if [ -z "$SRC" ]; then
  SRC="$(dirname "$(find "$tmp" -maxdepth 2 -name quickjs.c | head -1)")"
fi
[ -f "$SRC/quickjs.c" ] && [ -f "$SRC/quickjs.h" ] || fetch_die "could not locate quickjs.c/quickjs.h in archive"

mkdir -p "$tmp/stage"
for f in quickjs.c quickjs.h quickjs-atom.h quickjs-opcode.h quickjs-c-atomics.h \
         cutils.c cutils.h dtoa.c dtoa.h xsum.c xsum.h libregexp.c libregexp.h libregexp-opcode.h \
         libunicode.c libunicode.h libunicode-table.h list.h builtin-array-fromasync.h LICENSE; do
  if [ -f "$SRC/$f" ]; then
    cp "$SRC/$f" "$tmp/stage/$f"
  fi
done
TREE="$(fetch_tree_sha256 "$tmp/stage")"
if [ -n "$PINNED_TREE" ] && [ "$TREE" != "$PINNED_TREE" ]; then
  fetch_die "QuickJS-ng staged tree digest mismatch: expected $PINNED_TREE got $TREE"
fi
printf '%s\n' "$VER" > "$tmp/stage/QUICKJS_VERSION.txt"
printf 'quickjs %s %s %s\n' "$VER" "$SHA" "$TREE" > "$tmp/stage/.adh-fetch-version"
rm -rf "$TP"
mkdir -p "$(dirname "$TP")"
cp -R "$tmp/stage" "$TP"
echo ">> staged QuickJS-ng v${VER} into $TP ($(ls -1 "$TP" | wc -l | tr -d ' ') files)"
echo ">> done. QuickJS-ng $VER"
