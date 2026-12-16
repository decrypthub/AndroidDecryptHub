# ADH v3.1.2 — 安装 / 更新 / 卸载全链路加固与真机闭环验证

> 发布日期：2026-12-16｜手机模块 / Manager / Device Daemon / Agent / Host 统一版本：**3.1.2**（`versionCode 41`，Binder24，`adh.device/1` `lan-open`）｜配套 CLI：`android-decrypt-hub` **0.4.0**

## 本版修复与加固

### 1. 安装链路（`customize.sh` / `service.sh` / `action.sh`）
- **架构校验**：`customize.sh` 安装入口新增 `arm64-v8a` 校验，拦截不支持架构的静默错装。
- **流式安装回退与真实报错**：`customize.sh` 与 `action.sh` 在 `pm install --user 0 -r "$apk"` 失败时自动回退至流式安装 `pm install --user 0 -r -S "$apk_size" < "$apk"`，并输出真实失败原因不再吞错。
- **首次开机自愈**：Recovery / 非 `BOOTMODE` 刷入或刷入期 `pm install` 失败时写入一次性标记 `.manager_install_pending`，由 `service.sh` 在首次开机 `sys.boot_completed=1` 后自动校验 SHA-256 并补装 Manager 后清除标记。
- **减少磁盘写入**：`service.sh` 的 `module.prop` 状态刷新增加去重，仅状态变更时写入，避免每次开机重复写盘 300 次。

### 2. 更新链路（Manager `UpdateJson` / `HomeScreen`）
- 修复 `HomeScreen` 点击一次手动刷新后永久绕过 5 分钟更新缓存的缺陷。
- 为更新链接跳转增加 `runCatching` 保护，防止无浏览器精简测试机触发 `ActivityNotFoundException` 闪退。
- `UpdateJson.fetch` 增加 `User-Agent`、HTTP `200` 状态校验与 `finally { conn.disconnect() }`。

### 3. 卸载链路（`uninstall.sh`）
- 卸载时**先**校验并停止可能仍在运行的 `service.sh` 看门狗，再停止 `adh-device-daemon`，随后彻底清理 `/data/adb/adh/` 与 `/data/local/tmp/adh-ca-{apex,system}`，杜绝同步卸载时看门狗复活进程与重建目录。
- 显式使用 `/system/bin/getprop`（兼容回退 `getprop`），等待开机上限提升至 180 秒；后台清理采用双重子壳脱离 + `trap '' HUP` + 关闭标准流，避免阻塞 `post-fs-data`。
- 卸载桌面 **ADH Manager** 优先执行 `pm uninstall com.adh.manager`（覆盖多用户/双开），失败回退 `pm uninstall --user 0 com.adh.manager`，并保留重装保护。

## 真机闭环验证（PGP110 / Android 15 / SukiSU Ultra）

- **覆盖更新（`v3.1.0/39 → v3.1.2/41`）**：Manager 自动同步升版，重启后 `scope.json` 与自定义 CA 证书完整保留，Zygisk 与 `adh-device-daemon` 正常运行。
- **完整卸载**：执行模块卸载并重启后，`/data/adb/modules/adh`、`/data/adb/adh`、`/data/local/tmp/adh-ca-*`、`com.adh.manager` 及后台进程全部归零无残留。
- **全新手动安装**：手动刷入 `adh-bundle-v3.1.2.zip` 并重启，Manager 自动安装、`scope.json` 全新初始化、`action.sh` 拉起正常，电脑端 Host `3.1.2` + MCP `quick_triage` 与 `devices connect` 实连通过。

## 升级说明

- **手机端**：在 KernelSU / SukiSU / Magisk 中在线 OTA 更新，或刷入 `adh-bundle-v3.1.2.zip` 并重启。
- **电脑端**：下载配套 `adh-host-v3.1.2-{windows-x64,darwin-arm64,linux-x64}.zip`（或源码更新至 `v3.1.2`），CLI 沿用 `android-decrypt-hub 0.4.0`。
