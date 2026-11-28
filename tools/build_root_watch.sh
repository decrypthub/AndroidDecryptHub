#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/env.sh"
test -n "$ADH_NDK_BIN" || { echo 'No host NDK toolchain; set ANDROID_NDK_HOME' >&2; exit 1; }
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) compiler="$ADH_NDK_BIN/clang.exe" ;; *) compiler="$ADH_NDK_BIN/clang" ;; esac
mkdir -p "$ROOT/agent/build"
OUTPUT="$ROOT/agent/build/adh-root-watch"
TEMP="$OUTPUT.tmp.$$"
trap 'rm -f "$TEMP"' EXIT
"$compiler" --target=aarch64-linux-android26 -O2 -Wall -Wextra -Werror \
  "$ROOT/tools/native/root_watch.c" -o "$TEMP"
chmod 0755 "$TEMP"
mv -f "$TEMP" "$OUTPUT"
trap - EXIT
echo "Built agent/build/adh-root-watch (arm64-v8a; root-side perf collector; sha256=$(sha256sum "$OUTPUT" | awk '{print $1}'))"
