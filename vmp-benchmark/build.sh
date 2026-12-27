#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$ROOT/tools/lib/env.sh"

python "$SCRIPT_DIR/tools/vmp_cc.py" --gen-header "$SCRIPT_DIR/src/generated_vmp_assets.h"

OLLVM_ARG=""
if [[ -n "${VMP_OLLVM_FLAGS:-}" ]]; then
  OLLVM_ARG="-DVMP_OLLVM_FLAGS=$VMP_OLLVM_FLAGS"
fi

"$CMAKE" -S "$SCRIPT_DIR" -B "$SCRIPT_DIR/build" -G Ninja \
  -DCMAKE_MAKE_PROGRAM="$NINJA" -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
  -DANDROID_ABI="$ABI" -DANDROID_PLATFORM=android-26 -DCMAKE_BUILD_TYPE=Release \
  ${OLLVM_ARG:+"$OLLVM_ARG"} >/dev/null
"$CMAKE" --build "$SCRIPT_DIR/build" >/dev/null

# Also produce a stripped black-box copy for Layer-5 AI Agent benchmark testing
LLVM_STRIP="$(dirname "$TOOLCHAIN")/../../toolchains/llvm/prebuilt/windows-x86_64/bin/llvm-strip.exe"
if [[ -x "$LLVM_STRIP" ]]; then
  cp -f "$SCRIPT_DIR/build/libadhvmp_bench.so" "$SCRIPT_DIR/build/libadhvmp_bench_stripped.so"
  "$LLVM_STRIP" --strip-all "$SCRIPT_DIR/build/libadhvmp_bench_stripped.so"
fi

echo ">> built libadhvmp_bench.so + adh_vmp_bench_cli in $SCRIPT_DIR/build"
ls -la "$SCRIPT_DIR/build/libadhvmp_bench.so" "$SCRIPT_DIR/build/adh_vmp_bench_cli"
