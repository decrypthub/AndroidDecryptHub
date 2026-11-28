# 2.0.0 调用方无关能力迁移表

状态：代码已集成；最终放行只看 FINAL_ACCEPTANCE.md，不将模拟端点当成真机。当前不开发手机AI或新手机分析UI。

```text
面板 ─┐
CLI/MCP ─ Host：共享操作层／编排／分析／PC日志持久化
      └─ Device认证连接（USB或显式配对LAN） ─┐
可信手机SDK／未来客户端 ─ 同一Device能力服务 ├─ Agent控制面 + 独立bulk
                                           ┘   Hook／内存／dump／trace原始能力
```

| 原功能 | 统一入口／实际去向 | 收敛结果 |
|---|---|---|
| 设备发现／连接 | Devices + USB/LAN adapter；installation deviceId优先，connectionId/boot/daemon代际固定 | ADB仅显式连接／安装适配；业务失败不换通道或手机 |
| APP列表、图标、版本、进程、作用域、启停 | Device applications/processes/scope能力；MCP/面板共用device_bridge | 真实stateRevision与expectedProcesses；未知不冒充停止；稳定deviceId缓存，不以空LAN串号共享 |
| Hook方法、板块总开关、两级设置 | capture_controls → runtime_gateway → agent.request.write / controlledRead | 显式controller；精确目录／版本；同一shared Host/Device操作证据，不用UI过滤冒充停抓 |
| 加解密 | Java加解密预设；Native自定义逆向能力独立保留 | EVP/HMAC/ECDSA冷门Native算法预设不恢复；算法着色与输入预览仍保留 |
| 系统／网络／文件记录 | 独立Agent journal消费者 → Device DATA → PC事务提交后发布 | 不读共享POP；确切source/序号/gap、背压、清空代际；不承诺无限离线无损 |
| 内存／文件／指令大数据 | 64KiB分块、独立DATA、受限ticket、Host临时文件fsync/hash/rename | MCP回小receipt，完整数据留电脑；来源改变明确失败，不重prepare或trace |
| APP沙盒与文本编辑 | Device typed files（PM roots、nofollow、revision/hash CAS） | 在线／离线同一路径解释；未知／权限失败不回退su-shell |
| runtime_diagnostics | Device有界原始proc快照；Host做判断 | 设备不做分析，不依赖已冻结Agent来证明自己未冻结 |
| RootWatch | 固定已pin helper与有界手机scratch；Host落原始数据、投影和SHA | 精确nonce停自己的run，未知不猜PID；跨重启scratch有总预算及诊断，电脑历史不清理 |
| 脱壳／dump／trace及原MCP工具 | service.sendCmd单一Runtime网关，现有Host分析服务保留 | 真实写分类与controller；QBDI页留Host，旧大JSON／旧socket旁路不进入新路径 |
| Manager | APP范围、连接／授权、版本／模块维护 | 移除算法开关和分析UI；AIDL旧事务号保留，新能力附加 |
| 本地SDK | TrustedLocalDeviceClient + RuntimeController/RuntimeBulkGrant | 与USB/LAN共用DeviceOperations；无电脑Host也可调用；无手机HTTP/MCP/数据库 |
| 显式legacy | ADH_LEGACY_DEVICE_COMPAT=1（Host），ADH_AGENT_LEGACY_TCP=ON（构建） | 只作迁移适配，不是运行时失败后的fallback；新功能不依赖它 |

## 真实边界

- 控制权为每进程独占，不把Hook slot指针所有权当调用方身份。raw Agent token只在Device内存；USB管理凭据不证明电脑上的自然人/AI。
- 有效拒绝操作也有不可重放tombstone；unknown不重放、不靠超时洗白。严格递增序号允许不可复用空洞，recover同时观察controller/resource版本。
- Agent journal为有界128记录源，覆盖必须可见；PC提交cursor与记录同一事务。浏览器缓存不是唯一真源。
- Host HTTP/数据目录面向可信本机/受信网络；不要暴露到不可信公网。手机授权、Host operator角色与浏览器同源限制不是同一种边界。
- 旧USB历史保留原分区，不暗中改标成新安装deviceId；可按原scope读取，不把身份不明历史混进当前会话。
- Windows、协议夹具与一台已连接手机的证据分别记录；第二台离线不能写成双机实测。性能测试规模/读字节/丢失区间诚实报告。
- 本轮为本机交付；公开Release/PyPI发布不是默默发生的副作用。
