# Building ADH from source

The source repository does not commit generated binaries or captured target data. The [v0.3.12 prerelease](https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v0.3.12) has a flashable bundle built from this source.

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
bash tools/build_bundle.sh
```

The bundle builder compiles the Agent, fixed collector, Zygisk companion, Manager and Device Daemon. It uses **non-debuggable release APKs** signed with the existing local Manager signing identity so published users can upgrade in place. Do not regenerate or replace that key. The actual Manager certificate SHA-256 is compiled into the Daemon; the collector hash is pinned separately. Gradle tests must run before the final bundle build so they cannot leave an empty development pin in the deployed APK.

Output: `injector/zygisk/dist/adh-bundle-v2.0.1.zip`. Install in KernelSU/SukiSU or Magisk, then reboot. A successful module install alone does not prove that Manager updated: inspect its installed version, signing certificate and Device Binder availability. The installer preserves `/data/adb/adh/`; back it up privately before upgrading.

The published update manifest must not point at a missing release. Build and test locally, commit and push the version tag without advancing `main`, upload/publish the assets and verify public downloads, then push `main` with the new update manifest. Keep the Markdown changelog reachable from the version tag. Only a real manager online update, a changed boot ID and mapped-ELF/own-Sandbox behavior close the physical release gate.

## Host daemon

先在 `panel/` 执行 `npm ci`，再使用下面的 Host 入口。`npm start` 与 `npm test` 都先构建当前面板；`daemon/public/` 是忽略的生成目录，不提交预编译 HTML。已有实例通过私有 `daemon/.env.local` 指向原 `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`，不要因切换启动目录而换成空数据库。

```bash
cd daemon
npm ci
npm start
```

The Web viewer/CLI uses Host port `8088`, overridden with `ADH_HTTP_PORT`. Agent control/bulk use authenticated Device Runtime channels, not the retired Agent TCP listener. Set `ADH_DATA_DIR` and, where used, `ADH_CAPTURES_DIR` to preserve existing data. Keep `ADH_DATA_DIR` on a local filesystem: concurrent SQLite writers on a shared network drive can corrupt the index.

## Verification

```bash
cd daemon
node --test test/*.test.ts
```

Host tests, panel tests and Android JVM tests run without touching targets. The release also runs the current build-contract/operability gates; do not revive retired transport scripts from historical docs. Physical acceptance requires the dedicated rooted arm64 test phone and the owned Sandbox, not a daily-use phone.

## Windows x64 prebuilt Host

Build the panel and the independently versioned CLI first. The CLI entry is `from adh.cli import main; main()` from the `adh-cli` repository; use pinned PyInstaller 6.22.3. Then run `node tools/build_host_release.mjs --out OUTPUT --cli ADH_EXE --adb-dir PLATFORM_TOOLS --python-license PYTHON_LICENSE --pyinstaller-license PYINSTALLER_COPYING`. The output directory must be fresh. The builder bundles only locked production dependencies, the current panel, Node 24, ADB and the CLI. It rejects private configuration, data and links, inventories hashes and includes runtime licenses. `start.cmd` uses a stable per-user data directory for new installs; existing users must select their original data directory explicitly.
