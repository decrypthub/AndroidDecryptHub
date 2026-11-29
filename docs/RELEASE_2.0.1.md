# ADH v2.0.1

## 配套交付
- 手机：`adh-bundle-v2.0.1.zip`，arm64-v8a，模块及 Manager versionCode 34；包含 Agent、Zygisk companion、Device Daemon、非 debuggable Manager 和固定 collector。
- 电脑：`adh-host-v2.0.1-windows-x64.zip`，包含 Node 24、ADB、已构建面板和独立版本 0.2.1 的 CLI，无需安装 Node/npm/Python。其他系统使用同标签源码。
- 每个 ZIP 附 SHA-256。电脑包未做 Windows Authenticode 签名，首次运行可能出现系统安全提示。

## 本轮主要变化
- 当前 Device/Runtime 架构与冗余清理；不恢复旧 TCP/POP 或协议兼容分支。
- MessageDigest、HMAC、AES 分段输入及流式输出关联；GCM AAD、key/IV/模式和完整性边界明确。
- 面板切页/读取骨架、慢请求与失败重试；脱壳、SO、Maps 主从详情。
- 手机首页改为 CLI 连接地址和复制命令 `adh connect 127.0.0.1:8088`，在运行 Host 的电脑终端执行。移除旧网页地址发现和局域网扫描，不虚报 Host 在线。
- 更新清单使用可下载的版本化 ZIP 和可读取的 Markdown 说明。

## 升级顺序与保留数据
1. 私下备份原 Host 数据/采集目录以及手机 `/data/adb/adh/`；不要将这些数据上传。
2. 停止旧 Host，解压电脑包并将 `ADH_DATA_DIR` / `ADH_CAPTURES_DIR` 指向原目录；不能让两个 Host 共用同一数据库。
3. 在 KernelSU/SukiSU 或 Magisk 模块页更新 ADH，确认安装输出和 Manager 版本，然后重启手机。更早没有 `updateJson` 的模块需从本地安装一次。
4. 启动配套 Host，在电脑执行 `adh connect 127.0.0.1:8088`，明确连接和选择设备。KernelSU 不会更新电脑端。

沿用原 Manager 签名，支持覆盖安装，不需要卸载或清空 Manager；模块安装器保留已有注入范围和配对身份。若安装器报告 APK 安装失败，不要把模块安装成功误认为全部升级成功。

## 验证边界
支持 arm64-v8a；本轮物理发布验收使用专用 PGP110/API35 的现有 SukiSU Ultra 管理器（KernelSU 系），不等同每个 KernelSU/Magisk 版本或 ROM 都实测。历史 unknown 不自动重放，环境 skip 不计通过。Windows 包为 x64，未宣称 macOS/Linux 免构建。
