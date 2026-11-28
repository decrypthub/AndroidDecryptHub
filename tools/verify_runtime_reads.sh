#!/usr/bin/env bash
# Read-only Runtime maps/memory acceptance. No installation, app restart or reverse tunnel.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/verify_common.sh"
verify_resolve_env_host
if ! verify_require_current_runtime; then exit 0; fi
SERIAL="${ANDROID_SERIAL:-${ADH_SERIAL:-}}"
if [ -z "$SERIAL" ]; then echo 'RESULT:SKIP explicit ANDROID_SERIAL required'; exit 0; fi
set +e
node "$ROOT/tools/verify_runtime_reads.mjs" "$SERIAL" "$BASE" "${ADH_DEVICE_ID:-}" "${ADH_CONNECTION_ID:-}"
status=$?
set -e
[ "$status" -eq 77 ] && exit 0
exit "$status"
