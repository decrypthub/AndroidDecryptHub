#!/usr/bin/env bash
# Fetch QuickJS-ng (MIT, pure C11) — optional in-process bounded JS script evaluator for libadh_agent.so.
#
# Only the minimal core engine files (no libc/os/filesystem/subprocess modules) are staged into
# gitignored agent/third_party/quickjs/. When absent, libadh_agent.so still builds cleanly and
# script_eval reports available=false.
#
# Usage: tools/fetch_quickjs.sh [--force]
# Env:   QUICKJS_VERSION (default 0.10.1)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v cygpath >/dev/null 2>&1; then ROOT="$(cygpath -m "$ROOT")"; fi
TP="${ADH_QUICKJS_DIR:-$ROOT/agent/third_party}/quickjs"
VER="${QUICKJS_VERSION:-0.10.1}"
FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "!! unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [ "$FORCE" -ne 1 ] && [ -f "$TP/quickjs.c" ] && [ -f "$TP/quickjs.h" ] && [ -f "$TP/cutils.c" ]; then
  echo ">> QuickJS-ng already present ($TP)"
  echo ">> done. QuickJS-ng $VER"
  exit 0
fi

URL="https://github.com/quickjs-ng/quickjs/archive/refs/tags/v${VER}.tar.gz"
echo ">> downloading QuickJS-ng v${VER}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -sL --max-time 180 -o "$tmp/qjs.tar.gz" "$URL" || { echo "!! QuickJS-ng download failed"; exit 1; }
[ "$(wc -c < "$tmp/qjs.tar.gz")" -gt 100000 ] || { echo "!! QuickJS-ng tarball too small — download failed?"; exit 1; }
tar -xzf "$tmp/qjs.tar.gz" -C "$tmp"
SRC="$(find "$tmp" -maxdepth 2 -name quickjs.c -printf '%h\n' 2>/dev/null | head -1 || true)"
if [ -z "$SRC" ]; then
  SRC="$(dirname "$(find "$tmp" -maxdepth 2 -name quickjs.c | head -1)")"
fi
[ -f "$SRC/quickjs.c" ] && [ -f "$SRC/quickjs.h" ] || { echo "!! could not locate quickjs.c/quickjs.h in archive"; exit 1; }

rm -rf "$TP"
mkdir -p "$TP"
for f in quickjs.c quickjs.h quickjs-atom.h quickjs-opcode.h quickjs-c-atomics.h \
         cutils.c cutils.h dtoa.c dtoa.h xsum.c xsum.h libregexp.c libregexp.h libregexp-opcode.h \
         libunicode.c libunicode.h libunicode-table.h list.h builtin-array-fromasync.h LICENSE; do
  if [ -f "$SRC/$f" ]; then
    cp "$SRC/$f" "$TP/$f"
  fi
done
printf '%s\n' "$VER" > "$TP/QUICKJS_VERSION.txt"
echo ">> staged QuickJS-ng v${VER} into $TP ($(ls -1 "$TP" | wc -l | tr -d ' ') files)"
echo ">> done. QuickJS-ng $VER"
