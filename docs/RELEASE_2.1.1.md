# ADH v2.1.1

本版替代 v2.1.0，包含其无控制权采集观察和设备/APP 控制隔离，并修复发布联调发现的 Device 操作账本容量问题。

## 修复
- 保留全部已有操作记录，将账本字节上限从 2 MiB 提高到 8 MiB；1024 条记录上限、单笔结果 32 KiB 上限及未知副作用隔离保持不变，不自动裁剪旧记录。
- 写入前为最终回执预留 32 KiB 结果加 4 KiB 元数据。容量不足时返回 `LEDGER_FULL`，不派发业务效果、不推进 revision，避免执行成功后仅因回执超限而产生 unknown。
- 真实磁盘写入、rename 或 fsync 失败仍按原有保护处理。已经存在的 unknown 不因扩容而成功，也不自动重放；需要先检查其权威记录和目标状态，再显式确认处置。

## 交付与升级
手机：`adh-bundle-v2.1.1.zip`，arm64-v8a，versionCode 36。电脑：`adh-host-v2.1.1-windows-x64.zip`，含 Node 24、ADB、面板及独立版本 0.2.1 CLI。ZIP 附 SHA-256，Windows 包未做 Authenticode 签名。

沿用原 Manager 签名。先私下备份原数据；KernelSU/SukiSU 或 Magisk 更新手机模块后重启，电脑端单独替换配套 Host，仍指向原 `ADH_DATA_DIR` / `ADH_CAPTURES_DIR`，禁止双 Host 共用数据库。手机首页显示在电脑终端执行的 `adh connect 127.0.0.1:8088`，AI 客户端使用 `adh mcp` stdio。

观察与控制语义、支持平台和两物理设备验收边界沿用 [v2.1.0 说明](RELEASE_2.1.0.md)。扩容不是无限账本，达到字节或条数上限仍须显式归档。
