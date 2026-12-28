#!/usr/bin/env bash
# v2.7 — Zygisk module + scope file presence (module W).
# SKIP (not FAIL) when no device, no Magisk/KernelSU, or module not flashed yet.
# PASS when: Magisk or KernelSU present, /data/adb/modules/adh exists, scope.json writable,
#            writing com.adh.sandbox into allowlist round-trips.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/verify_common.sh"
verify_resolve_env

if [ -z "${SERIAL:-}" ] || ! adb -s "$SERIAL" get-state >/dev/null 2>&1; then
  echo "SKIP  verify_v27_zygisk (no device)"
  exit 0
fi

ROOT_MGR="$(adb -s "$SERIAL" shell 'su -c "if test -x /data/adb/ksud || test -x /data/adb/ksu/bin/ksud; then echo KSU; elif test -d /data/adb/magisk; then echo MAGISK; else echo NO; fi"' 2>/dev/null | tr -d '\r' || true)"
if [ "$ROOT_MGR" != "KSU" ] && [ "$ROOT_MGR" != "MAGISK" ]; then
  echo "SKIP  verify_v27_zygisk (no Magisk/KernelSU on device)"
  exit 0
fi

MOD="$(adb -s "$SERIAL" shell 'su -c "test -d /data/adb/modules/adh && echo YES || echo NO"' 2>/dev/null | tr -d '\r' || true)"
if [ "$MOD" != "YES" ]; then
  echo "SKIP  verify_v27_zygisk (adh Zygisk module not installed — flash injector/zygisk/dist/adh-zygisk.zip)"
  exit 0
fi

# Round-trip scope write (does not require cold-start inject for this check).
#
# Snapshot the operator's scope first and restore it on exit: leaving com.adh.sandbox in the
# Zygisk allowlist makes every later device check run with TWO agent copies in the sandbox
# process — its own System.loadLibrary copy (/data/app/.../libadh_agent.so) plus the Zygisk
# module's /data/adb/modules/adh/libadh_agent.so — and the two race for the same GOT slots,
# so "replaced=0" shows up nondeterministically in v04/v05/v07/v20/v26.
SCOPE_PROBE="$(adb -s "$SERIAL" shell 'su -c "if [ ! -e /data/adb/adh/scope.json ]; then echo __ADH_SCOPE_MISSING__; elif [ ! -f /data/adb/adh/scope.json ]; then echo __ADH_SCOPE_NOT_FILE__; else echo __ADH_SCOPE_PRESENT__; if base64 /data/adb/adh/scope.json 2>/dev/null; then echo __ADH_SCOPE_OK__; else echo __ADH_SCOPE_READ_FAILED__; fi; fi"' 2>/dev/null | tr -d '\r' || true)"
PRIOR_STATE=""
PRIOR_B64=""
if printf '%s\n' "$SCOPE_PROBE" | grep -qx '__ADH_SCOPE_MISSING__'; then
  PRIOR_STATE=missing
elif printf '%s\n' "$SCOPE_PROBE" | grep -qx '__ADH_SCOPE_PRESENT__' \
  && printf '%s\n' "$SCOPE_PROBE" | grep -qx '__ADH_SCOPE_OK__'; then
  PRIOR_STATE=present
  PRIOR_B64="$(printf '%s\n' "$SCOPE_PROBE" | grep -v '__ADH_SCOPE_' | tr -d '[:space:]' || true)"
  if [ -z "$PRIOR_B64" ] || ! printf '%s' "$PRIOR_B64" | grep -Eq '^[A-Za-z0-9+/]+={0,2}$'; then
    echo "!! /data/adb/adh/scope.json exists but could not be read safely; refusing to overwrite it" >&2
    echo "RESULT:FAIL"
    exit 1
  fi
  if [ -z "$(printf '%s' "$PRIOR_B64" | base64 -d 2>/dev/null | tr -d '[:space:]' || true)" ]; then
    echo "!! /data/adb/adh/scope.json exists but is empty; refusing to overwrite it" >&2
    echo "RESULT:FAIL"
    exit 1
  fi
else
  echo "!! cannot determine /data/adb/adh/scope.json state safely; refusing to overwrite it" >&2
  echo "RESULT:FAIL"
  exit 1
fi
RESTORED=0
restore_scope() {
  [ "$RESTORED" = "1" ] && return 0
  RESTORED=1
  local target readback attempt
  if [ "$PRIOR_STATE" = "missing" ]; then
    target="$(printf '%s' '{"version":1,"mode":"allowlist","packages":[]}' | base64 | tr -d '\n\r')"
  else
    target="$PRIOR_B64"
  fi
  for attempt in 1 2; do
    adb -s "$SERIAL" shell "su -c \"echo $target | base64 -d > /data/adb/adh/scope.json && chmod 644 /data/adb/adh/scope.json\"" >/dev/null 2>&1 || true
    readback="$(adb -s "$SERIAL" shell 'su -c "base64 /data/adb/adh/scope.json 2>/dev/null"' 2>/dev/null | tr -d '[:space:]' || true)"
    if [ "$readback" = "$target" ]; then
      if [ "$PRIOR_STATE" = "present" ]; then
        echo ">> restored prior Zygisk scope"
      else
        echo ">> no prior scope file — left an empty allowlist (sandbox self-loads; no double injection)"
      fi
      return 0
    fi
  done
  echo "!! WARN: could not verify restored Zygisk scope (expected ${target:0:16}..., got ${readback:0:16}...)" >&2
  return 1
}
trap 'restore_scope || true' EXIT
trap 'restore_scope || true; exit 130' INT
trap 'restore_scope || true; exit 143' TERM
trap 'restore_scope || true; exit 129' HUP

SCOPE_JSON='{"version":1,"mode":"allowlist","packages":["com.adh.sandbox"]}'
B64="$(printf '%s' "$SCOPE_JSON" | base64 | tr -d '\n\r')"
adb -s "$SERIAL" shell "su -c \"mkdir -p /data/adb/adh && echo $B64 | base64 -d > /data/adb/adh/scope.json && chmod 644 /data/adb/adh/scope.json\"" >/dev/null
GOT="$(adb -s "$SERIAL" shell 'su -c "cat /data/adb/adh/scope.json"' 2>/dev/null | tr -d '\r' || true)"

set +e
OUT="$(node - "$GOT" <<'EOF'
const got = process.argv[2] || '';
const ok = got.includes('com.adh.sandbox') && got.includes('allowlist');
console.log(ok ? 'RESULT:PASS' : 'RESULT:FAIL');
if (!ok) { console.error('scope round-trip failed, got:', got.slice(0, 200)); process.exit(1); }
EOF
)"
set -e
echo "$OUT"
ALIVE=1  # not sandbox-gated
verify_gate "v2.7 zygisk scope round-trip" 0 && exit 0 || exit 1
