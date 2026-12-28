#!/usr/bin/env bash
# Fetch the Dobby arm64 static library — the agent's native inline-hook backend (module B/WS-A).
#
# Dobby patches a function's entry (by address) so targets that never go through a GOT slot can
# still be hooked; it links statically into libadh_agent.so (no extra .so, no JNI_OnLoad).
# Verified by tools/verify_v28_inlinehook.sh. Idempotent, gitignored under agent/third_party/dobby/.
#
# Default versions are SHA-256 pinned (AAR and extracted-tree digest). A different
# DOBBY_VERSION requires DOBBY_AAR_SHA256; the cache records version + pin and is verified
# before reuse, and a checksum mismatch aborts before extraction.
#
# Usage: tools/fetch_dobby.sh [--force]
# Env:
#   DOBBY_VERSION     default 1.2 (pinned)
#   DOBBY_AAR_URL     override download URL
#   DOBBY_AAR_SHA256  required SHA-256 pin for an unpinned version (or custom mirror/artifact)
#   ADH_DOBBY_DIR     parent of the dobby cache directory
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v cygpath >/dev/null 2>&1; then ROOT="$(cygpath -m "$ROOT")"; fi
source "$ROOT/tools/lib/fetch_common.sh"
TP="${ADH_DOBBY_DIR:-$ROOT/agent/third_party}/dobby"
VER="${DOBBY_VERSION:-1.2}"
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
  1.2)
    KNOWN_SHA="251f48ae21686d7f69276c50644ca345f450e45110057437f7d76bb14cddf3a1"
    KNOWN_TREE="13698cc9a7d5644b66b7368c891ebe03ec8e59234b8c8d2ac6a9bcb383568175"
    ;;
esac
if [ -n "${DOBBY_AAR_SHA256:-}" ]; then
  SHA="$(fetch_require_sha256 DOBBY_AAR_SHA256 "$DOBBY_AAR_SHA256")"
  if [ "$SHA" = "$KNOWN_SHA" ]; then PINNED_TREE="$KNOWN_TREE"; else PINNED_TREE=""; fi
else
  [ -n "$KNOWN_SHA" ] || fetch_die "Dobby version '$VER' is not pinned; set DOBBY_AAR_SHA256=<sha256> (and optionally DOBBY_AAR_URL) to fetch it"
  SHA="$KNOWN_SHA"
  PINNED_TREE="$KNOWN_TREE"
fi
URL="${DOBBY_AAR_URL:-https://repo1.maven.org/maven2/io/github/vvb2060/ndk/dobby/$VER/dobby-$VER.aar}"

USE_CACHE=0
if [ "$FORCE" -ne 1 ]; then
  MARKER="$(fetch_cache_marker "$TP")"
  if [ -n "$MARKER" ]; then
    case "$MARKER" in
      "dobby $VER $SHA "*)
        CACHE_PREFIX="dobby $VER $SHA "
        CACHE_TREE="${MARKER#"$CACHE_PREFIX"}"
        if [ -n "$PINNED_TREE" ] && [ "$CACHE_TREE" != "$PINNED_TREE" ]; then
          fetch_die "cached Dobby tree marker does not match the pinned tree for $VER (got $CACHE_TREE); re-run with --force to refetch"
        fi
        if [ -f "$TP/lib/arm64-v8a/libdobby.a" ] && [ -f "$TP/include/dobby.h" ]; then
          fetch_check_cached_tree "Dobby $VER" "$TP" "$CACHE_TREE"
          USE_CACHE=1
        else
          echo ">> cached Dobby is incomplete; re-fetching"
        fi
        ;;
      *)
        echo ">> cached Dobby marker is for another version/pin; re-fetching $VER"
        ;;
    esac
  elif [ -e "$TP" ]; then
    echo ">> cached Dobby has no version/checksum marker; re-fetching $VER"
  fi
fi

if [ "$USE_CACHE" -eq 1 ]; then
  echo ">> Dobby prebuilt already present and verified ($TP)"
  echo ">> done. Dobby $VER"
  exit 0
fi

command -v curl >/dev/null 2>&1 || fetch_die "missing required tool: curl"
command -v unzip >/dev/null 2>&1 || fetch_die "missing required tool: unzip"
echo ">> downloading Dobby $VER AAR"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --max-time 180 -o "$tmp/dobby.aar" "$URL" || fetch_die "Dobby AAR download failed"
fetch_verify_file "Dobby $VER AAR" "$tmp/dobby.aar" "$SHA"
unzip -oq "$tmp/dobby.aar" -d "$tmp/d" || fetch_die "could not unzip Dobby AAR"
A="$(find "$tmp/d" -name libdobby.a -path '*arm64-v8a*' | head -1)"
HDR="$(find "$tmp/d" -name 'dobby.h' | head -1)"
[ -n "$A" ] && [ -n "$HDR" ] || fetch_die "could not locate libdobby.a / dobby.h in the AAR"
mkdir -p "$tmp/stage/lib/arm64-v8a" "$tmp/stage/include"
cp "$A" "$tmp/stage/lib/arm64-v8a/libdobby.a"
cp "$HDR" "$tmp/stage/include/dobby.h"
TREE="$(fetch_tree_sha256 "$tmp/stage")"
if [ -n "$PINNED_TREE" ] && [ "$TREE" != "$PINNED_TREE" ]; then
  fetch_die "Dobby extracted tree digest mismatch: expected $PINNED_TREE got $TREE"
fi
printf 'dobby %s %s %s\n' "$VER" "$SHA" "$TREE" > "$tmp/stage/.adh-fetch-version"
mkdir -p "$(dirname "$TP")"
rm -rf "$TP"
cp -R "$tmp/stage" "$TP"
echo ">> extracted libdobby.a ($(wc -c < "$TP/lib/arm64-v8a/libdobby.a" | tr -d ' ') bytes) + dobby.h"
echo ">> done. Dobby $VER"
