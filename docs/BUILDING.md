# Building ADH from source

The source repository does not commit generated binaries or captured target data. Prebuilt bundles are distributed on the [GitHub Releases](https://github.com/decrypthub/AndroidDecryptHub/releases) page.

## Prerequisites

- Android SDK with compileSdk 36 and build tools; set `ANDROID_SDK_ROOT`.
- Android NDK `28.2.13676358` (or a compatible host NDK for the agent); set `ANDROID_NDK_HOME`.
- CMake, Ninja, JDK 17, Bash, Node.js 24, npm, and `adb`.
- A dedicated rooted `arm64-v8a` device for Zygisk and device acceptance. ART structural resolution is principally validated on SDK 35 and secondarily on SDK 36.

The Gradle wrappers are included under `device/` and `sandbox-app/`. The build scripts resolve a Windows SDK layout by default and support Linux NDK tools when `ANDROID_NDK_HOME` points to them.

## Native agent and test fixture

```bash
bash tools/fetch_dobby.sh
bash tools/fetch_lsplant.sh   # optional; enables the LSPlant Java hook backend
bash tools/fetch_qbdi.sh      # optional; instruction tracing backend
bash tools/build_agent.sh
bash tools/build_detect.sh
```

`build_agent.sh` stages the stripped `libadh_agent.so` into the sandbox app's `jniLibs`. It keeps debug symbols locally and does not commit them.

## Device bundle

```bash
# Strict release build (requires ADH_KEYSTORE_FILE + libQBDI.so, runs clean Manager R8 build,
# emits .zip + .sha256 + .manifest.json):
bash tools/build_bundle.sh --release

# Local dev/in-place debug-identity build (explicitly opt into local debug signing):
bash tools/build_bundle.sh --release --allow-debug-sign --prune-dist
```

The bundle builder compiles the Agent, fixed collector, Zygisk companion, R8-shrunk Manager (`isMinifyEnabled = true`, `isShrinkResources = true`), and Device Daemon. Before compiling, it verifies that `AdhJavaHookBridge.java` matches the embedded DEX header SHA-256 and that all version files agree. The actual Manager certificate SHA-256 is compiled into the Daemon; the collector hash is pinned separately.

Outputs in `injector/zygisk/dist/`:
- `adh-bundle-vX.Y.Z.zip` (installable in KernelSU / SukiSU / Magisk)
- `adh-bundle-vX.Y.Z.zip.sha256`
- `adh-bundle-vX.Y.Z.manifest.json` (git commit, signing mode, Manager signer cert SHA-256, `hasQbdi`, and per-file SHA-256 inventory)

**Managed release signing & single-tag CI release**: set `ADH_KEYSTORE_FILE`, `ADH_KEYSTORE_PASSWORD`, `ADH_KEY_ALIAS`, and `ADH_KEY_PASSWORD` locally, or configure repository secrets `ADH_KEYSTORE_B64` (base64-encoded keystore), `ADH_KEYSTORE_PASSWORD`, `ADH_KEY_ALIAS`, `ADH_KEY_PASSWORD` (and optionally `PYPI_API_TOKEN`) in GitHub Actions so `.github/workflows/release.yml` builds and publishes the Android bundle, all three Host packages, and the PyPI CLI atomically from one `v*.*.*` tag. Keep your release keystore backed up privately so existing users can upgrade in place.

The published update manifest must not point at a missing release. Build and test locally, commit and push the version tag without advancing `main`, upload/publish the assets and verify public downloads, then push `main` with the new update manifest. Keep the Markdown changelog reachable from the version tag. Only a real manager online update, a changed boot ID and mapped-ELF/own-Sandbox behavior close the physical release gate.

## Host daemon

The browser workbench has been removed, so there is no panel build prerequisite; just install dependencies in `daemon/`. Existing instances point at their original `ADH_DATA_DIR` / `ADH_CAPTURES_DIR` through private `daemon/.env.local`; do not switch to an empty database just because the startup directory changed.

```bash
cd daemon
npm ci
npm start
```

The CLI, HTTP API, WebSocket event stream, and MCP endpoint use Host port `8088`, overridden with `ADH_HTTP_PORT`. Agent control/bulk use authenticated Device Runtime channels, not the retired Agent TCP listener. Set `ADH_DATA_DIR` and, where used, `ADH_CAPTURES_DIR` to preserve existing data. Keep `ADH_DATA_DIR` on a local filesystem: concurrent SQLite writers on a shared network drive can corrupt the index.

## Verification

```bash
cd daemon
node --test test/*.test.ts
```

Host tests and Android JVM tests run without touching targets. The release also runs the current build-contract/operability gates; do not revive retired transport scripts from historical docs. Physical acceptance requires the dedicated rooted arm64 test phone and the owned Sandbox, not a daily-use phone.

## Cross-platform prebuilt Host (Windows / macOS / Linux)

Build the in-repo CLI (`cli/`, PyPI `android-decrypt-hub`) via PyInstaller `--onedir`. Then run `node tools/build_host_release.mjs --out OUTPUT --cli ADH_BIN --cli-version <CLI_VER> --python-license PYTHON_LICENSE --pyinstaller-license PYINSTALLER_COPYING` (plus `--adb-dir PLATFORM_TOOLS` on Windows). The builder supports Windows x64 (`start.cmd`/`cli.cmd`), macOS arm64/x64 (`start.sh`/`cli.sh`), and Linux x64/arm64 (`start.sh`/`cli.sh`), and `.github/workflows/release.yml` builds and attaches all three platforms automatically on `v*.*.*` tags.
