# ADH v2.2.0 本地 LAN 配套候选

**本地候选，未公开发布 / 未做本轮真机验收。** 不是 GitHub Release、在线更新完成或用户现装验收。正式公开版本仍为 v2.1.1；本地 `update.json` 仅预留候选版本信息，不表示远程 URL 已有资源，不能用于在线更新。

## 范围与身份

- 基于主仓 `f64b4c3f8a4222f613114f5bef1a4f1d4355ba44` 的既有 LAN 实现；隔离分支仅调整版本和打包说明，不重新实现直连、不修改 adh-cli。
- 手机模块 / Manager / Device Daemon / Agent / Host 均为 **2.2.0**，手机 versionCode **37**；Manager 与 Device Daemon 成对更新，Binder **24**。网络为 `adh.device/1`、TLS `lan-open`；APP 仍使用当前认证本地 Runtime UDS，不保留公开 v2.1.1 的旧配对协议。
- 手机支持范围沿用现有 arm64-v8a、root＋Zygisk 环境；minSdk 26 是构建边界，不是所有 ROM 的承诺。历史无线沙盒证据只覆盖 PGP110/API35，不当作本轮安装验收。
- 电脑包为 Windows x64，内置 Node 24、预构建 Panel、生产依赖、可选 USB ADB 适配器与独立版本 **0.2.1 源码构建 CLI**。该 CLI 来源和哈希见包清单；不声称 PyPI 已发布 0.2.1。既有已发布 0.2.0 的 run/tasks 兼容性证据沿用先前用户旅程报告。

## 本机交付清单

本次外部交付目录：`C:/Users/diiho/.orca/bots/bot/reports/2026-11-30-adh-lan-candidate-f64b4c3/`。

| 文件 | 用途 |
|---|---|
| `packages/adh-bundle-v2.2.0.zip` | 手机 root 管理器本地安装；含 Zygisk、Agent、固定 collector、Device Daemon 与配套 Manager |
| `packages/manager-v2.2.0.apk` | 从同一 bundle 提取的原字节 Manager；仅在自动安装失败时按原签名安装 |
| `packages/adh-host-v2.2.0-windows-x64.zip` | 电脑 Host 与 CLI 的完整便携分发包 |
| `PACKAGE-MANIFEST.json` / `PACKAGE-LIST.txt` | 每包绝对路径、字节数、SHA256、源码 commit、版本/协议与来源 |
| `VERIFICATION.txt` / `commands/` | 原始命令、stdout/stderr、退出码、包内容与签名核验，以及未执行项 |
| `MODIFIED_FILE.zip` / `DIFF_FILE.patch` / `ROLLBACK.sh` | 本轮版本/打包/文档差异及隔离源码回滚；不是手机自动回滚器 |

## 安装与使用顺序（本轮未执行）

1. 私下保留原模块、Manager、Host 包与原数据备份；候选目录不含任何用户数据或凭据。不要清空或迁移旧身份、scope、暂停位及 unknown。先停止旧 Host，禁止双 Host 共用数据库。
2. 在支持的 KernelSU/SukiSU/Magisk 管理器内从本地文件安装 bundle，沿用现有 Manager 签名；按原模块流程重启。若 Manager 自动安装失败，安装本包提取的配套 Manager。手机各组件成对升级，不将旧 Daemon 和新 Manager 混用。本步骤不要求 USB 首次配对；通过用户已有可信文件传输方式取得本地包即可。
3. 电脑完整解压 Host；升级时明确设置原 `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`。纯 LAN 可先设置 `ADH_LAN_ONLY=1`，再运行 `start.cmd`；不重启或替换其他共享 Host。
4. 手机打开 ADH Manager → 连接 → 开启“局域网调试”，确认可信网络风险并读取实际 IP＋端口。任何能访问端口的客户端均可调试；TLS 不独立认证首次对端，勿暴露公网。关闭开关会关闭已有 LAN 流。
5. 在电脑 `cli.cmd` 终端执行下列命令；`PHONE_IP`、`OPERATION_ID` 等使用现场返回值，不是预置身份。

```bash
adh connect 127.0.0.1:8088
adh run devices --arguments '{"action":"connect","transport":"lan","address":"PHONE_IP","port":8762}' --json
adh tasks get OPERATION_ID --include-result --json
```

以上代码块用于 Git Bash；附带 `cli.cmd` 使用 Windows 命令提示符，连接命令改用以下引号（Host 包 README 同步提供此写法）：

```cmd
adh run devices --arguments "{\"action\":\"connect\",\"transport\":\"lan\",\"address\":\"PHONE_IP\",\"port\":8762}" --json
```

`adh connect` 指向**电脑 Host HTTP**，不是手机 8762。查询同一个操作至 `state=succeeded` 且带 LAN `connectionId` 才表示连接完成；queued、help、health 或空列表不代表完整调试成功。选择同一连接中已注入且运行的授权目标后，可沿用 `process_list`、`maps_query` 等现有操作。unknown 仅追踪原操作，不自动重发。

## 原包回退与验证边界

候选构建源码提交：`0ff13f25740af091890b20897c261cfd8821860a`（仅本地隔离分支，未推送）；后续文档核验收口不改变包内源码身份。手机 ZIP、Manager 与 Windows Host ZIP 已完成 CRC / SHA256 和实际内容核对，Host 的 244 个清单文件逐项匹配；Manager 保留旧 signer，Daemon DEX 中的 Manager signer pin 和固定 collector SHA 均核对实际字节。Windows Host 沿用未做 Authenticode 签名的 ZIP 分发边界。

离线实测还包括包内 Node＋CLI 可执行文件、README 的 Windows cmd 命令、生产 Host 路由与生产 Kotlin 夹具：全新 LAN-only Host 无 USB/登记文件，run 后查询原任务至 succeeded，transport=lan、TLS1.3，device.info 对上同一夹具身份。该检查不以 health 或空列表冒充调试通过；并未连接真实 Android 或验证目标 maps。命令与退出码在 `PACKAGED-CLI-PROOF.json` 和原始 `commands/`。首轮 JVM 142 项含 2 个 SKIP，原生库构建后 ABI 补测 2/2；符号链接夹具 SKIP 不算通过。

原手机包：`X:/Project/github/DecryptHub-all/ADH/AndroidDecryptHub/injector/zygisk/dist/adh-bundle-v2.1.1.zip`。原电脑包：`X:/Project/github/DecryptHub-all/ADH/_live/release-2.1.0-desktop-20261129/publish/adh-host-v2.1.1-windows-x64.zip`。回退资产的实际字节、SHA256 与提取 Manager 位置在本轮清单重新核对；旧包恢复旧配对协议，**不满足新 LAN 首连需求**，也不能与 Binder24 混用。降级可能需要 root 管理器/Android 既有流程，不保证普通 APK 覆盖降级成功，不通过卸载清数据绕过签名或版本保护。

本轮仅自动化/离线协议、构建、签名与内容核验；不连接手机、不安装/启停/重启设备、不读取用户数据、不更新公共 feed/latest、不打公开标签、不上传 Release/PyPI、不合并或推主线。新候选的真实 LAN → 已运行授权目标非空 maps_query 验收留待另行授权。
