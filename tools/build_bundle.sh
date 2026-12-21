#!/usr/bin/env bash
# Build one KernelSU/Magisk-installable bundle containing the Zygisk module and Manager APK,
# together with its .sha256 checksum and .manifest.json build inventory.
#
# Usage:
#   tools/build_bundle.sh [--release] [--allow-debug-sign] [--clean] [--prune-dist]
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib/env.sh"

PRUNE_DIST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --release)
      export ADH_RELEASE_STRICT=1
      export ADH_CLEAN_GRADLE=1
      shift
      ;;
    --allow-debug-sign)
      export ADH_ALLOW_DEBUG_SIGN=1
      shift
      ;;
    --clean)
      export ADH_CLEAN_GRADLE=1
      shift
      ;;
    --prune-dist)
      PRUNE_DIST=1
      shift
      ;;
    -h|--help)
      sed -n '2,7p' "$0"
      exit 0
      ;;
    *)
      echo "!! unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

ZY="$ROOT/injector/zygisk"
DIST="$ZY/dist"
MODULE_ZIP="$DIST/adh-zygisk.zip"
APK="$ROOT/device/manager/build/outputs/apk/release/manager-release.apk"
VERSION="$(awk -F= '$1 == "version" { print $2 }' "$ZY/module/module.prop" | tr -d '\r')"
VERSION_CODE="$(awk -F= '$1 == "versionCode" { print $2 }' "$ZY/module/module.prop" | tr -d '\r')"
[ -n "$VERSION" ] || { echo "!! module version is missing" >&2; exit 1; }

echo ">> building Zygisk module"
bash "$ROOT/tools/build_zygisk.sh"

[ -f "$MODULE_ZIP" ] || { echo "!! Zygisk module missing: $MODULE_ZIP" >&2; exit 1; }
[ -f "$APK" ] || { echo "!! Manager APK missing: $APK" >&2; exit 1; }

SIGNING_MODE="unknown"
MANAGER_CERT_SHA256=""
ROOT_WATCH_SHA256=""
HAS_QBDI="false"
if [ -f "$ZY/.stage_meta.env" ]; then
  # shellcheck disable=SC1090
  source "$ZY/.stage_meta.env"
  rm -f "$ZY/.stage_meta.env"
fi

STAGE="$ZY/.bundle-stage.$$"
BUNDLE="$DIST/adh-bundle-$VERSION.zip"
BUNDLE_SHA="$BUNDLE.sha256"
BUNDLE_MANIFEST="$DIST/adh-bundle-$VERSION.manifest.json"
rm -rf "$STAGE"
mkdir -p "$STAGE"
trap 'rm -rf "$STAGE"' EXIT
cp -R "$ZY/.stage/." "$STAGE/"
cp "$APK" "$STAGE/manager.apk"
# Text mode ("hash  name"), not GNU binary ("hash *name"): Android toybox sha256sum -c
# rejects the asterisk form and would abort customize.sh on Magisk/ROMs without busybox.
(cd "$STAGE" && sha256sum manager.apk | awk '{print $1 "  manager.apk"}' > manager.apk.sha256)
cat > "$STAGE/INSTALL.txt" <<'EOF'
ADH combined KernelSU / Magisk installer

1. Install this ZIP from KernelSU / SukiSU / Magisk -> Modules -> Install from storage.
2. The installer attempts to install the bundled ADH Manager APK automatically.
3. Reboot so Zygisk loads the module.
4. Open ADH Manager and configure the target package allowlist.

If Manager auto-install fails, use the module Action button in KernelSU/Magisk. You can
also extract manager.apk from this ZIP and run:
  adb -s <serial> install -r manager.apk
EOF

rm -f "$BUNDLE" "$BUNDLE_SHA" "$BUNDLE_MANIFEST"
if command -v zip >/dev/null 2>&1; then
  (cd "$STAGE" && zip -r9 "$BUNDLE" . >/dev/null)
elif command -v node >/dev/null 2>&1; then
  (cd "$STAGE" && node "$ROOT/tools/lib/pack_zip.mjs" "$BUNDLE" .)
else
  echo "!! need zip or node to pack the bundle" >&2
  exit 1
fi

GIT_COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo 'unknown')"
GIT_DIRTY="$( [ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ] && echo 'true' || echo 'false' )"

node - "$STAGE" "$BUNDLE" "$BUNDLE_SHA" "$BUNDLE_MANIFEST" "$VERSION" "$VERSION_CODE" "$SIGNING_MODE" "$MANAGER_CERT_SHA256" "$ROOT_WATCH_SHA256" "$HAS_QBDI" "$GIT_COMMIT" "$GIT_DIRTY" <<'NODE'
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const [
  stageDir, bundlePath, shaPath, manifestPath,
  version, versionCode, signingMode, managerCertSha256,
  rootWatchSha256, hasQbdi, gitCommit, gitDirty,
] = process.argv.slice(2);

const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const bundleName = path.basename(bundlePath);
const bundleSha = sha256File(bundlePath);
const bundleBytes = fs.statSync(bundlePath).size;
fs.writeFileSync(shaPath, `${bundleSha}  ${bundleName}\n`, 'utf8');

const files = {};
const walk = (dir) => {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else {
      const rel = path.relative(stageDir, full).replace(/\\/g, '/');
      files[rel] = { bytes: fs.statSync(full).size, sha256: sha256File(full) };
    }
  }
};
walk(stageDir);

const manifest = {
  schemaVersion: 1,
  bundle: bundleName,
  version,
  versionCode: Number(versionCode) || 0,
  bytes: bundleBytes,
  sha256: bundleSha,
  signingMode,
  managerCertSha256: managerCertSha256 || null,
  rootWatchSha256: rootWatchSha256 || null,
  hasQbdi: hasQbdi === 'true',
  gitCommit,
  gitDirty: gitDirty === 'true',
  builtAt: new Date().toISOString(),
  files,
};
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
NODE

rm -rf "$STAGE"
trap - EXIT

if [ "$PRUNE_DIST" = "1" ]; then
  for old in "$DIST"/adh-bundle-*; do
    [ -e "$old" ] || continue
    case "$old" in
      "$BUNDLE"|"$BUNDLE_SHA"|"$BUNDLE_MANIFEST") continue ;;
      *) rm -f "$old" ;;
    esac
  done
  echo ">> pruned older adh-bundle-* artifacts in $DIST"
fi

echo ">> combined bundle: $BUNDLE ($(wc -c <"$BUNDLE" | tr -d ' ') bytes)"
echo ">> checksum:        $BUNDLE_SHA"
echo ">> manifest:        $BUNDLE_MANIFEST"
