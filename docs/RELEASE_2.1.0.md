# ADH v2.1.0

## 配套交付
- 手机模块：`adh-bundle-v2.1.0.zip`，arm64-v8a，模块、Manager 和 Device Daemon versionCode 35。
- 电脑：`adh-host-v2.1.0-windows-x64.zip`，含 Node 24、ADB、已构建面板及独立版本 0.2.1 的 `adh` CLI。ZIP 均附 SHA-256；Windows 包未做 Authenticode 签名。

## 本轮变化
- 不持有控制权也能通过专用观察接口读取采集快照；面板分别显示采集实况与新鲜度、控制权、上次操作结果。
- 观察不会申请或续签控制租约，不做 discovery，不创建采集 worker，也不扩大事件及 bulk 权限。只有缓存时标记历史，不冒充实时数据。
- APP 控制锁只影响同一认证设备上的对应 APP；设备级锁仍覆盖该设备，Host 级人工暂停仍保持全局。
- 写入前校验、完整进程代际、控制 epoch、版本核对和迟到写入围栏保留。unknown 不自动重放，也不会因当前状态吻合或查不到记录就变为成功或未执行。

## 升级
先私下备份原 Host 数据及手机 `/data/adb/adh/`。停止旧 Host，将配套电脑包的 `ADH_DATA_DIR`、`ADH_CAPTURES_DIR` 指向原目录；禁止两个 Host 共用数据库。在 KernelSU/SukiSU 或 Magisk 模块页更新 ADH 后重启手机。Manager 沿用原签名，不需卸载或清空数据。

电脑端运行 `start.cmd`，在电脑终端执行 `adh connect 127.0.0.1:8088`，显式连接设备并选择目标。手机首页仍显示 CLI 连接命令，不恢复局域网网页地址扫描。KernelSU 只更新手机模块，电脑包须单独更新。AI 客户端通过 `adh mcp` 的 stdio 接入，不直接配置 HTTP `/mcp`。

## 验证范围
本轮采集观察及交接在专用 PGP110/API35、自有 Sandbox、两个独立授权身份上实测；两台物理设备交叉隔离仅有确定性夹具覆盖，不宣称实测所有 ROM 或 KernelSU 变体。快照不证明旧操作执行结果，不保证断网期间实时。具体发布安装、重启与产物核对结果随 Release 验收记录提供。
