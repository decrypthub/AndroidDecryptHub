# injector/ — Module W (Zygisk + Manager)

> 任务先从[文档库索引](../docs/INDEX.md)路由到本页；职责/入口变化时同一提交维护本 MAP 与机器索引。

| Path | Role |
|---|---|
| `zygisk/` | Magisk Zygisk module source + packager |
| `zygisk/jni/` | Companion `.so` (`main.cpp`) — reads `/data/adb/adh/scope.json`, opens the agent from the module-dir fd, loads it with `android_dlopen_ext`, passes the real package, then calls `adh_agent_start` |
| `zygisk/module/` | Magisk module skeleton (`module.prop`, installer/action scripts, boot status scripts, META-INF) |
| `zygisk/dist/adh-zygisk.zip` | Build output (`bash tools/build_zygisk.sh`) |
| `zygisk/dist/adh-bundle-vX.Y.Z.zip` | Versioned module + verified `manager.apk` + root Device Daemon APK |
| `manager/` | **DEPRECATED stub** — Manager APK moved to `device/manager` (Jetpack Compose). See `manager/README.md`. |

## Scope contract

Scope JSON path and constants live in **`device/core`** (`AdhPaths` / `ScopeConfig` / `ScopeJson`). Zygisk path strings in `zygisk/jni/` **must stay in sync** with `device/core` `AdhPaths`.

```json
{"version":1,"mode":"allowlist","packages":["com.example.target"]}
```

- Empty / missing file → inject nothing (fail-loud empty allowlist).
- Hard excludes: `zygote`, `zygote64`, `system_server`, `com.adh.manager`.
- After changing scope, cold-start the target app.
- `post-fs-data.sh` resets runtime markers; `service.sh` starts `daemon.apk` with root `app_process`, while the root companion recreates `zygisk_loaded` after a real Zygisk load.
- `build_zygisk.sh` rejects missing Zygisk C exports, pins the built Manager certificate into Device Daemon, and packages `daemon.apk` plus its launcher.
- Agent load is fail-loud: `preAppSpecialize` opens `libadh_agent.so` via `getModuleDir()` + `openat`; `postAppSpecialize` only calls `android_dlopen_ext(ANDROID_DLEXT_USE_LIBRARY_FD)` (never `getModuleDir()` in post — Zygisk Next deadlocks).
- Companion calls `adh_agent_set_package` before `adh_agent_start`; early injection must not report `zygote64` as the target package.
- Companion sets `DLCLOSE_MODULE_LIBRARY`, so the Zygisk module `.so` is unloaded after post-specialize; the agent `.so` stays loaded for the session.
- KernelSU scope-read SELinux rules are re-applied by `post-fs-data.sh`; Magisk still uses module-root `sepolicy.rule`.

## Build

```bash
bash tools/build_agent.sh      # prerequisite
bash tools/build_zygisk.sh     # -> injector/zygisk/dist/adh-zygisk.zip
bash tools/build_bundle.sh     # -> injector/zygisk/dist/adh-bundle-vX.Y.Z.zip
bash tools/flash_device.sh --reboot  # KernelSU ksud / Magisk install + reboot
```

## P5 真实 Zygisk 隔离验收（2026-11-16）

`zygisk/fixture` 只在显式构建中给同一 main.cpp 覆盖状态目录/broker；默认宏仍是 Device/core 契约。额外默认契约构建不安装。`tools/build_p5_zygisk.sh` 只构建，`tools/verify_p5_zygisk.ts` 显式 opt-in 负责私有模块/包与两次手机重启；不调用生产 installer/service 脚本。companion/post 增加有界元数据审计，无缓存正文。实测与默认部署未验证边界见 docs/P5_ZYGISK_ACCEPTANCE.md。
