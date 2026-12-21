#!/usr/bin/env bash
# Build ADH Zygisk companion .so + Magisk module zip (adh-zygisk.zip).
# Always configures the incremental Agent build with explicit transport options,
# so a module zip cannot silently reuse a stale legacy/local CMake cache.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/env.sh"
node "$ROOT/tools/check_release_versions.mjs"

ZY="$ROOT/injector/zygisk"
JNI="$ZY/jni"
MOD="$ZY/module"
DIST="$ZY/dist"
AGENT_SO="$ROOT/agent/build/libadh_agent.so"
MANAGER_APK="$ROOT/device/manager/build/outputs/apk/release/manager-release.apk"
DAEMON_APK="$ROOT/device/daemon/build/outputs/apk/release/daemon-release.apk"
ROOT_WATCH="$ROOT/agent/build/adh-root-watch"
RELEASE_STRICT="${ADH_RELEASE_STRICT:-0}"
ALLOW_DEBUG_SIGN="${ADH_ALLOW_DEBUG_SIGN:-0}"
CLEAN_GRADLE="${ADH_CLEAN_GRADLE:-$RELEASE_STRICT}"

# Verify embedded Java bridge DEX/header match AdhJavaHookBridge.java BEFORE compiling the agent.
node - "$ROOT/agent/java/com/adh/agent/AdhJavaHookBridge.java" \
       "$ROOT/agent/src/hook/adh_java_hook_bridge_dex.h" \
       "$ROOT/agent/src/hook/adh_java_hook_bridge.dex" <<'NODE'
const fs = require('fs');
const crypto = require('crypto');
const [src, hdr, dex] = process.argv.slice(2);
const expected = crypto.createHash('sha256').update(fs.readFileSync(src)).digest('hex');
const hdrText = fs.readFileSync(hdr, 'utf8');
const declared = hdrText.match(/^\/\/ Source SHA-256: ([a-f0-9]{64})$/m)?.[1];
if (declared !== expected) {
  console.error(`!! AdhJavaHookBridge.java changed without regenerating DEX/header (run tools/build_java_hook_bridge.sh)`);
  process.exit(1);
}
const embedded = Buffer.from([...hdrText.matchAll(/0x([a-f\d]{2})\b/gi)].map((m) => parseInt(m[1], 16)));
if (!embedded.equals(fs.readFileSync(dex))) {
  console.error('!! adh_java_hook_bridge_dex.h bytes differ from adh_java_hook_bridge.dex');
  process.exit(1);
}
NODE

SIGNING_MODE="debug"
if [ -n "${ADH_KEYSTORE_FILE:-}" ]; then
  [ -f "$ADH_KEYSTORE_FILE" ] || { echo "!! ADH_KEYSTORE_FILE not found: $ADH_KEYSTORE_FILE" >&2; exit 1; }
  SIGNING_MODE="release"
elif [ "$RELEASE_STRICT" = "1" ] && [ "$ALLOW_DEBUG_SIGN" != "1" ]; then
  echo "!! ADH_RELEASE_STRICT=1 requires ADH_KEYSTORE_FILE (or explicit --allow-debug-sign / ADH_ALLOW_DEBUG_SIGN=1)" >&2
  exit 1
fi
echo ">> Android signing mode: $SIGNING_MODE"

echo ">> checking incremental libadh_agent.so build and explicit transport configuration"
bash "$ROOT/tools/build_agent.sh"
[ -f "$AGENT_SO" ] || { echo "!! agent .so still missing"; exit 1; }

echo ">> building fixed root-side collector"
bash "$ROOT/tools/build_root_watch.sh"
[ -f "$ROOT_WATCH" ] || { echo "!! fixed root collector missing"; exit 1; }
ROOT_WATCH_SHA256="$(sha256sum "$ROOT_WATCH" | awk '{print $1}')"
[[ "$ROOT_WATCH_SHA256" =~ ^[a-f0-9]{64}$ ]] || { echo "!! invalid root collector build hash"; exit 1; }

# Version pairing is an invariant, not a convention: the agent reports AGENT_VER at hello and the
# host compares it with module.prop, so a stale AGENT_VER ships a module that lies about its own
# contents. Fail the build instead of discovering it after a flash.
MOD_VER="$(awk -F= '$1 == "version" { print $2 }' "$MOD/module.prop" | tr -d '\r')"
AGENT_VER="$(sed -n 's/^#define AGENT_VER[[:space:]]*"\(.*\)"/\1/p' "$ROOT/agent/src/bootstrap/agent_internal.h" | head -n 1 | tr -d '\r')"
if [ "v$AGENT_VER" != "$MOD_VER" ]; then
  echo "!! version mismatch: module.prop=$MOD_VER but agent AGENT_VER=$AGENT_VER"
  echo "   bump both (and update.json / Manager / Device Daemon) or fix the one that is stale"
  exit 1
fi
echo ">> version pairing ok: $MOD_VER"

echo ">> building ADH Manager for daemon caller authentication"
(
  cd "$ROOT/device"
  if [ "$CLEAN_GRADLE" = "1" ]; then
    bash ./gradlew :manager:clean :manager:assembleRelease --console=plain
  else
    bash ./gradlew :manager:assembleRelease --console=plain
  fi
)
[ -f "$MANAGER_APK" ] || { echo "!! Manager APK missing: $MANAGER_APK"; exit 1; }

APKSIGNER="$(find "$SDK/build-tools" -type f \( -name apksigner -o -name apksigner.bat \) 2>/dev/null | sort -V | tail -n 1)"
[ -n "$APKSIGNER" ] && [ -f "$APKSIGNER" ] || { echo "!! apksigner not found under $SDK/build-tools"; exit 1; }
MANAGER_CERT_SHA256="$("$APKSIGNER" verify --print-certs "$MANAGER_APK" \
  | awk -F': ' '/certificate SHA-256 digest/ { print $NF; exit }' \
  | tr -d '\r[:space:]')"
if [[ ! "$MANAGER_CERT_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "!! invalid Manager signing certificate digest: $MANAGER_CERT_SHA256"
  exit 1
fi
echo ">> building Root Device Daemon (Manager signer $MANAGER_CERT_SHA256; collector $ROOT_WATCH_SHA256)"
(
  cd "$ROOT/device"
  bash ./gradlew :daemon:assembleRelease \
    -PadhManagerCertSha256="$MANAGER_CERT_SHA256" \
    -PadhRootWatchSha256="$ROOT_WATCH_SHA256" \
    --console=plain
)
[ -f "$DAEMON_APK" ] || { echo "!! Device Daemon APK missing: $DAEMON_APK"; exit 1; }

NDK_BUILD="$NDK/ndk-build.cmd"
[ -f "$NDK_BUILD" ] || NDK_BUILD="$NDK/ndk-build"
[ -f "$NDK_BUILD" ] || [ -x "$NDK_BUILD" ] || { echo "missing ndk-build at $NDK"; exit 1; }

echo ">> ndk-build Zygisk companion ($ABI)"
# NDK_PROJECT_PATH must contain jni/; OUT goes under injector/zygisk/obj+libs
rm -rf "$ZY/libs" "$ZY/obj"
"$NDK_BUILD" -C "$ZY" NDK_PROJECT_PATH="$ZY" APP_BUILD_SCRIPT="$JNI/Android.mk" \
  NDK_APPLICATION_MK="$JNI/Application.mk" -j"$(nproc 2>/dev/null || echo 4)"

COMPANION="$ZY/libs/$ABI/libadh.so"
[ -f "$COMPANION" ] || { echo "!! companion missing: $COMPANION"; exit 1; }
if ! "$READELF" --dyn-syms --wide "$COMPANION" | awk '$NF == "zygisk_module_entry" { found=1 } END { exit !found }'; then
  echo "!! companion does not export the required C symbol: zygisk_module_entry"
  exit 1
fi
echo ">> verified export: zygisk_module_entry"
if ! "$READELF" --dyn-syms --wide "$COMPANION" | awk '$NF == "zygisk_companion_entry" { found=1 } END { exit !found }'; then
  echo "!! companion does not export the required C symbol: zygisk_companion_entry"
  exit 1
fi
echo ">> verified export: zygisk_companion_entry"

STAGE="$ZY/.stage"
rm -rf "$STAGE"
mkdir -p "$STAGE/zygisk" "$STAGE/bin" "$STAGE/META-INF/com/google/android"
cp "$MOD/module.prop" "$STAGE/"
cp "$MOD/customize.sh" "$STAGE/"
cp "$MOD/action.sh" "$STAGE/"
cp "$MOD/post-fs-data.sh" "$STAGE/"
cp "$MOD/sepolicy.rule" "$STAGE/"
cp "$MOD/service.sh" "$STAGE/"
cp "$MOD/uninstall.sh" "$STAGE/"
cp "$MOD/init-scope.sh" "$STAGE/"
cp "$MOD/device-daemon" "$STAGE/"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$STAGE/"
cp -R "$ROOT/third_party_licenses" "$STAGE/"
cp "$MOD/META-INF/com/google/android/update-binary" "$STAGE/META-INF/com/google/android/"
cp "$MOD/META-INF/com/google/android/updater-script" "$STAGE/META-INF/com/google/android/"
cp "$COMPANION" "$STAGE/zygisk/$ABI.so"
cp "$AGENT_SO" "$STAGE/libadh_agent.so"
cp "$ROOT_WATCH" "$STAGE/bin/adh-root-watch"
chmod 0755 "$STAGE/bin/adh-root-watch"
if [ "$(sha256sum "$STAGE/bin/adh-root-watch" | awk '{print $1}')" != "$ROOT_WATCH_SHA256" ]; then
  echo "!! packaged root collector differs from the binary pinned into Device Daemon"; exit 1
fi
# Optional tracer payload: shipped in the MODULE (never in the sandbox APK - a real target does not
# carry it). The companion hands an fd to allowlisted processes only when /data/adb/adh/qbdi.enabled
# exists, so the default injection carries no QBDI code, mapping or string at runtime.
QBDI_SO="$ROOT/agent/third_party/qbdi/lib/libQBDI.so"
HAS_QBDI="false"
if [ -f "$QBDI_SO" ]; then
  cp "$QBDI_SO" "$STAGE/libQBDI.so"
  HAS_QBDI="true"
elif [ "$RELEASE_STRICT" = "1" ]; then
  echo "!! ADH_RELEASE_STRICT=1 refuses bundle without libQBDI.so (run tools/fetch_qbdi.sh first)" >&2
  exit 1
else
  echo "!! libQBDI.so absent - the module will ship without the optional tracer (run tools/fetch_qbdi.sh)"
fi
cp "$DAEMON_APK" "$STAGE/daemon.apk"

# Record verified build metadata next to $STAGE (never inside $STAGE, so never zipped) for build_bundle.sh manifest.
cat > "$ZY/.stage_meta.env" <<META
SIGNING_MODE=$SIGNING_MODE
MANAGER_CERT_SHA256=$MANAGER_CERT_SHA256
ROOT_WATCH_SHA256=$ROOT_WATCH_SHA256
HAS_QBDI=$HAS_QBDI
META

mkdir -p "$DIST"
ZIP="$DIST/adh-zygisk.zip"
rm -f "$ZIP"
(
  cd "$STAGE"
  if command -v zip >/dev/null 2>&1; then
    zip -r9 "$ZIP" . >/dev/null
  elif command -v node >/dev/null 2>&1; then
    node - "$ZIP" <<'NODE'
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const out = process.argv[2];
// Minimal store+deflate ZIP writer (no deps).
function crc32(buf) {
  let c = ~0;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return ~c >>> 0;
}
function walk(dir, base = '') {
  const entries = [];
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    const rel = base ? `${base}/${name}` : name;
    if (fs.statSync(p).isDirectory()) entries.push(...walk(p, rel));
    else entries.push({ rel: rel.replace(/\\/g, '/'), data: fs.readFileSync(p) });
  }
  return entries;
}
const files = walk('.');
const parts = [];
const central = [];
let offset = 0;
for (const f of files) {
  const name = Buffer.from(f.rel);
  const raw = f.data;
  const deflated = zlib.deflateRawSync(raw);
  const useDeflate = deflated.length < raw.length;
  const payload = useDeflate ? deflated : raw;
  const method = useDeflate ? 8 : 0;
  const crc = crc32(raw);
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(0, 6);
  local.writeUInt16LE(method, 8);
  local.writeUInt16LE(0, 10);
  local.writeUInt16LE(0, 12);
  local.writeUInt32LE(crc, 14);
  local.writeUInt32LE(payload.length, 18);
  local.writeUInt32LE(raw.length, 22);
  local.writeUInt16LE(name.length, 26);
  local.writeUInt16LE(0, 28);
  const localOff = offset;
  parts.push(local, name, payload);
  offset += local.length + name.length + payload.length;
  const cen = Buffer.alloc(46);
  cen.writeUInt32LE(0x02014b50, 0);
  cen.writeUInt16LE(20, 4);
  cen.writeUInt16LE(20, 6);
  cen.writeUInt16LE(0, 8);
  cen.writeUInt16LE(method, 10);
  cen.writeUInt16LE(0, 12);
  cen.writeUInt16LE(0, 14);
  cen.writeUInt32LE(crc, 16);
  cen.writeUInt32LE(payload.length, 20);
  cen.writeUInt32LE(raw.length, 24);
  cen.writeUInt16LE(name.length, 28);
  cen.writeUInt16LE(0, 30);
  cen.writeUInt16LE(0, 32);
  cen.writeUInt16LE(0, 34);
  cen.writeUInt16LE(0, 36);
  cen.writeUInt32LE(0, 38);
  cen.writeUInt32LE(localOff, 42);
  central.push(cen, name);
}
const centralBuf = Buffer.concat(central);
const end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0);
end.writeUInt16LE(0, 4);
end.writeUInt16LE(0, 6);
end.writeUInt16LE(files.length, 8);
end.writeUInt16LE(files.length, 10);
end.writeUInt32LE(centralBuf.length, 12);
end.writeUInt32LE(offset, 16);
end.writeUInt16LE(0, 20);
fs.writeFileSync(out, Buffer.concat([...parts, centralBuf, end]));
console.log('wrote', out, fs.statSync(out).size);
NODE
  else
    echo "!! need zip or node to pack Magisk module"; exit 1
  fi
)
[ -f "$ZIP" ] || { echo "!! zip failed"; exit 1; }
echo ">> Magisk module: $ZIP ($(wc -c <"$ZIP" | tr -d ' ') bytes)"
echo "   flash via Magisk → Modules → Install from storage"
echo "   scope file on device: /data/adb/adh/scope.json (Root Device Daemon writes it)"
