# tools — 当前构建与验收导航

> 任务先从[文档库索引](../docs/INDEX.md)路由到本页；职责/入口变化时同一提交维护本 MAP 与机器索引。

当前是认证 Device/Runtime，无 Agent TCP 回拨端口。脚本不在循环开始时自动改 reverse 或重启共享 Host。

| 工具 | 用途 |
|---|---|
| check_docs_index.mjs / test_docs_index.mjs | 无依赖、本地文档索引/文件/符号/链接检查及拒绝反例；不连接 Host/ADB |
| verify_pick.mjs | 按改动推荐，默认只打印，--run 才执行 |
| verify_host.sh / verify_all.sh | Host 子集 / 完整注册表；精确名单以 verify_all.sh 为准，不维护漂移计数 |
| verify_runtime_reads.sh / .mjs | 显式 SERIAL、自有沙盒 maps/真实内存只读验收；不装包、不重启、不改端口 |
| lib/verify_common.sh | 环境、真实前提探测、PASS/FAIL/SKIP、已有进程所有权 |
| lib/env.sh | SDK/ABI 与显式安装；APK 安装不附带 Agent 部署 |
| lib/verify_fetch.mjs | 带版本证明的验收 HTTP 客户端，不重试冲突或自动提权 |
| build_agent.sh / build_detect.sh / build_zygisk.sh | 各自构建，不暗改在线设备 |
| build_bundle.sh / check_release_versions.mjs | 成对签名/pin、版本一致性；不代替实际部署核对 |
| build_host_release.mjs / test_host_release.mjs | Windows x64 便携包、依赖/私有文件门禁和 CLI→Host→手机 LAN 说明；--candidate 标记本地候选，见 docs/RELEASE_2.2.0.md；不发布或安装 |
| lib/pack_zip.mjs | 无依赖 ZIP 打包（release bundle / 宿主包后备）；central directory 标记 Unix version-made-by 并把 `st_mode` 写入 external attrs 高 16 位，保留可执行位 |
| test_module_scripts.mjs | 模块安装脚本与 GitHub Actions 权限/发布契约静态检查；不执行发布或访问网络 |
| backup_device_upgrade.ts | 源码仓外私有备份并核哈希；保护当前 device-rpc/identity.json，不依赖退役的回拨配置 |
| flash_device.sh | 显式刷包，不替代单个 UI/Host 验收 |
| test_build_capability_bundle.mjs | 构建/安装契约与退役开关负对照 |

沙盒本机回归入口：`node sandbox-native/tests/test_critical_balance.mjs` 验证合成
JNI copied/direct critical 深度和对齐 FF 内存，不访问 ADB 或安装/注入进程。

dev_up.sh、verify_v01.sh、verify_v02.sh、verify_v10_events.sh、verify_v37_agent_reconnect.sh、run_native_fixture.mjs 已删除，不保留恢复开关。
maps/memory 迁到 verify_runtime_reads；事件恢复由 Host 持久化/生命周期测试覆盖；连接/授权由当前 Device/Runtime 测试覆盖，不为跑老脚本恢复 TCP/POP。

完整模式使用已准备环境，Host 模式不发现 ADB。设备验收仍拒绝日常机，保护 scope、现有连接、未决 unknown 和其他应用。缺环境写 SKIP 及原因；断言失败非零退出，不被后续 SKIP 掩盖。

P5 隔离脚本仅操作其创建的临时包、设备域、HTTP 端口和文件，保护原安装/设备身份，不依赖 Agent 回拨端口。原生 GOT、Java、QBDI、collector 专项验收保留真实执行门禁；只跑受影响项，不默认全量设备脚本。

源码门禁沿实际所属模块追踪：runtime_commands、memory_service、capture_service、artifact_service、dump_service、unpack_service；纯共享代码在 shared/。不固定依赖已删除的 service.ts 或旧全局 state 导出。
