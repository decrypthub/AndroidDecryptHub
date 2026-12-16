# ADH v3.1.1 — 补齐模块完整卸载清理流程

> 发布日期：2026-12-16｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.1.1**（`versionCode 40`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.4.0**

## 本版修复

- **补齐模块 `uninstall.sh` 完整卸载闭环**：
  - 在 KernelSU / SukiSU / Magisk 中卸载 ADH 模块并重启时，自动执行 `uninstall.sh`：
    1. 按 PID + `/proc/<pid>/cmdline` 精确停止可能残留的 `adh-device-daemon`；
    2. 彻底清理 `/data/adb/adh/`（含 `scope.json`、`cacerts/`、运行日志、PID、supervisor 锁与设备账本）及 `/data/local/tmp/adh-ca-apex`、`/data/local/tmp/adh-ca-system`；
    3. 待系统开机完成（`sys.boot_completed=1`）且确认模块未重新安装后，自动通过 `pm uninstall --user 0 com.adh.manager` 一并卸载桌面上的 ADH Manager App（重装保护：若模块目录已重新出现则跳过，绝不误删新版 Manager）。
  - `customize.sh` 与 `tools/build_zygisk.sh` 已将 `uninstall.sh` 纳入必填载荷与权限校验（`0755`），并新增 `tools/test_module_scripts.mjs` 纳入 CI 门禁。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线更新或刷入 `adh-bundle-v3.1.1.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.1.1-{windows-x64,darwin-arm64,linux-x64}.zip`（或源码更新至 `v3.1.1`），CLI 沿用 `android-decrypt-hub 0.4.0`。
