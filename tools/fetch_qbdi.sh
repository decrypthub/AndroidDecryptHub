#!/usr/bin/env bash
# Fetch the QBDI arm64-Android prebuilt (for instruction-level trace, module I.3).
# Downloads headers + libQBDI.so into agent/third_party/qbdi and optionally stages the .so
# into the sandbox jniLibs so the app can dlopen it. Idempotent. (third_party is gitignored.)
#
# Default versions are SHA-256 pinned (archive and extracted-tree digest). A different
# QBDI_VERSION requires QBDI_SHA256. The cache records version + pin and is verified before
# reuse; a download checksum mismatch aborts before extraction.
#
# Usage: tools/fetch_qbdi.sh [--force]
# Env:
#   QBDI_VERSION       default 0.12.1 (pinned)
#   QBDI_URL           override archive URL
#   QBDI_SHA256        required SHA-256 pin for an unpinned version (or custom mirror/artifact)
#   ADH_QBDI_DIR       cache destination (default agent/third_party/qbdi)
#   ADH_QBDI_JNILIBS   sandbox staging dir (only used when ADH_STAGE_SANDBOX_QBDI=1)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v cygpath >/dev/null 2>&1; then ROOT="$(cygpath -m "$ROOT")"; fi
source "$ROOT/tools/lib/fetch_common.sh"
VER="${QBDI_VERSION:-0.12.1}"
FORCE=0
usage() { sed -n '2,16p' "$0"; }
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
  0.12.1)
    KNOWN_SHA="c72ee67c5939cff32f047b32012b6cbd879324c3272fa788a1b1d686b10a8e8d"
    KNOWN_TREE="37d2f72c0389119293ec9532d0d42636b91bcf739b750af573b8612c140a9d89"
    ;;
esac
if [ -n "${QBDI_SHA256:-}" ]; then
  SHA="$(fetch_require_sha256 QBDI_SHA256 "$QBDI_SHA256")"
  if [ "$SHA" = "$KNOWN_SHA" ]; then PINNED_TREE="$KNOWN_TREE"; else PINNED_TREE=""; fi
else
  [ -n "$KNOWN_SHA" ] || fetch_die "QBDI version '$VER' is not pinned; set QBDI_SHA256=<sha256> (and optionally QBDI_URL) to fetch it"
  SHA="$KNOWN_SHA"
  PINNED_TREE="$KNOWN_TREE"
fi
TAR="QBDI-$VER-android-AARCH64.tar.gz"
URL="${QBDI_URL:-https://github.com/QBDI/QBDI/releases/download/v$VER/$TAR}"
DEST="${ADH_QBDI_DIR:-$ROOT/agent/third_party/qbdi}"
JNILIBS="${ADH_QBDI_JNILIBS:-$ROOT/sandbox-app/app/src/main/jniLibs/arm64-v8a}"

USE_CACHE=0
if [ "$FORCE" -ne 1 ]; then
  MARKER="$(fetch_cache_marker "$DEST")"
  if [ -n "$MARKER" ]; then
    case "$MARKER" in
      "qbdi $VER $SHA "*)
        CACHE_PREFIX="qbdi $VER $SHA "
        CACHE_TREE="${MARKER#"$CACHE_PREFIX"}"
        if [ -n "$PINNED_TREE" ] && [ "$CACHE_TREE" != "$PINNED_TREE" ]; then
          fetch_die "cached QBDI tree marker does not match the pinned tree for $VER (got $CACHE_TREE); re-run with --force to refetch"
        fi
        if [ -f "$DEST/lib/libQBDI.so" ] && [ -d "$DEST/include/QBDI" ]; then
          fetch_check_cached_tree "QBDI $VER" "$DEST" "$CACHE_TREE"
          USE_CACHE=1
        else
          echo ">> cached QBDI is incomplete; re-fetching"
        fi
        ;;
      *)
        echo ">> cached QBDI marker is for another version/pin; re-fetching $VER"
        ;;
    esac
  elif [ -e "$DEST" ]; then
    echo ">> cached QBDI has no version/checksum marker; re-fetching $VER"
  fi
fi

if [ "$USE_CACHE" -eq 1 ]; then
  echo ">> QBDI already present and verified ($DEST)"
else
  command -v curl >/dev/null 2>&1 || fetch_die "missing required tool: curl"
  command -v tar >/dev/null 2>&1 || fetch_die "missing required tool: tar"
  echo ">> downloading $TAR"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --max-time 180 -o "$tmp/$TAR" "$URL" || fetch_die "QBDI archive download failed"
  fetch_verify_file "QBDI $VER archive" "$tmp/$TAR" "$SHA"
  tar xzf "$tmp/$TAR" -C "$tmp" || fetch_die "could not extract QBDI archive"
  mkdir -p "$tmp/stage"
  cp -R "$tmp/usr/local/include" "$tmp/stage/include"
  cp -R "$tmp/usr/local/lib" "$tmp/stage/lib"
  TREE="$(fetch_tree_sha256 "$tmp/stage")"
  if [ -n "$PINNED_TREE" ] && [ "$TREE" != "$PINNED_TREE" ]; then
    fetch_die "QBDI extracted tree digest mismatch: expected $PINNED_TREE got $TREE"
  fi
  printf 'qbdi %s %s %s\n' "$VER" "$SHA" "$TREE" > "$tmp/stage/.adh-fetch-version"
  rm -rf "$DEST"
  mkdir -p "$(dirname "$DEST")"
  cp -R "$tmp/stage" "$DEST"
  echo ">> extracted headers + libQBDI.so ($(wc -c < "$DEST/lib/libQBDI.so" | tr -d ' ') bytes)"
fi

if [ "${ADH_STAGE_SANDBOX_QBDI:-0}" = "1" ]; then
  # Explicitly opt-in only: a sandbox APK that ships the tracer is NOT a product-shaped test - a
  # real target never carries it. The product path is module payload + companion fd delivery.
  mkdir -p "$JNILIBS"
  cp "$DEST/lib/libQBDI.so" "$JNILIBS/libQBDI.so"
  echo ">> WARNING: staged libQBDI.so into the sandbox jniLibs (ADH_STAGE_SANDBOX_QBDI=1)."
  echo "   This makes the sandbox pass regardless of the real injection path - do not use it as"
  echo "   product acceptance; tools/verify_v10_qbdi.sh delivers the library at runtime instead."
else
  echo ">> NOT staging libQBDI.so into the sandbox APK (product-shaped: targets do not carry it)"
fi
