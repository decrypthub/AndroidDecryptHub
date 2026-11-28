# 两级 Hook 管理

Host、Web 和 MCP 共用 `capture_controls`。它不是记录过滤，也不从命中次数推断是否安装。

## 操作语义

- `get`：只读配置、实际 Native / Java 方法目录、进程代和控制版本。Java 未发现时目录明确未就绪。
- `discover`：明确请求 Java 重载目录，不启用观测；属于受版本围栏约束的目标操作。
- `save`：按 `serial + package` 保存草稿，校验配置版本。离线使用明确标记的历史目录；不存地址或运行时句柄，不自动重连应用。
- `apply`：指定一个已核验的在线 session，带配置 `expectedRevision`、刚读到的 `runtimeToken` 及 Host `_operation` 版本。先排空、停止、设置精确选择及家族策略，再启动并逐项读回。共享方法取启用功能所选集合的并集；必要依赖单独标注。已有 Hook 计划持有的会话拒绝覆盖。

父级是独立总闸，关闭后保存子项选择；重新打开不会自动选择新增方法。Java 停用是软停用观测，底层 LSPlant 补丁可保留；Native 只恢复仍由本采集器持有的 GOT 槽位。

状态区分保存待应用、完整应用、部分失败和未知。未知写入不重放、不自动撤回；保留逐步回执并由既有操作账本隔离。超时不能等同于失败：本轮真实设备曾进入系统 freezer，所有线程的 wchan 为 `do_freezer_trap`，测试改用自有前台宿主验证，没有修改系统 freezer 策略。

## 接口

HTTP：`GET/POST /api/capture/controls`；MCP：`capture_controls`。参数为 `action, serial, package, session, expectedRevision, runtimeToken, config, confirmRisk`。写入还需要既有 `_operation` 元数据。`get` 返回目标控制快照和 `saveControl`（Host 配置写入快照），不能拿一个资源的版本替代另一个。

`config.schemaVersion=1`；`features` 包含 digest、hmac、symmetric、asymmetric、tls、aead、system、file，各自有独立 `enabled` 和稳定方法 ID 数组 `methods`。`modules` 指定 crypto/file/system 的 Native 模块范围；crypto 留空意味着扫描已加载模块，Native 应用须明确确认风险。

## 本轮实现与仍缺的范围

Web 设置收敛为 Hook 管理 / 显示过滤 / 界面偏好 / 高级。Hook 管理采用固定目录快照、功能/方法两栏、进程选择、合并应用、跨目标草稿保留/放弃、只读刷新后的明确版本采用。显示过滤不再展示记录数，旧“由命中记录生成的 Hook 状态”入口已撤下；分析范围保留在高级。

真实 ART 双重载测试暴露原安装器会拦截 SIGSEGV 并跨 JNI 长跳转；该机制已移除。ART 的 Dobby 适配器改用完整绝对跳转，且串行保护 Dobby 的全局 near 选项，普通 Native hook 保留原偏好。改动后，两台授权手机的同 Host 自加载路径通过精确 digest、设备隔离及共享 HTTP 版本围栏实测；A 机另通过 Native access、父级停用及子项保留、第二重载安装与三轮启停，B 机原 digest 同时保留。实际 Web 另验证了 A 机双重载独立启停、父级停用与恢复、跨功能搜索和移动布局。此结论只覆盖已执行路径，不是所有 ROM 的通用证明。

Manager 当前设备域用户路径、全部算法/工具与真实注入矩阵、最终无上下文独立体验、旧逻辑收尾及最终交付尚未完成，不得以本文件替代最终验收。

预览复验的 9 项功能检查通过，但严格现场前后比较失败：原 `com.adh.sandbox` 的 TCP session 从 s_2zgr 变为 s_3lcx，PID 28885 / starttime 53704094 未变。两机 scope/endpoint/module 哈希、原 reverse 均相同，自有包与上传清理完成。报告保留 FAIL，不将功能成功冒充整个现场检查通过；此前无浏览器的修正版双机 9/9 报告严格现场比较通过。

## MessageDigest 累计输入证据（此前阶段）

2026-11-28 此前摘要阶段 Hook 同时观察 `getInstance`、`update`、`reset`、`clone` 和全部 `digest` 重载；终结记录通过对象身份与计算周期关联输入，不使用 tid/时间邻近猜测。`digest()` 没有本次参数不意味着摘要输入为空；`digest(byte[] output,int offset,int length)` 的数组是输出。

- `inputScope=digest-update-chain-before-call` / `java-rich/3`：调用前复制的累计已观察输入，`cryptoObjectId`/`cryptoFlowId` 区分对象/周期，`inputUpdateCount` 记录成功外层 update 次数。
- `inputComplete` 只表示当前周期的生命周期覆盖；`inputTruncated`、`inputGap` 也必须一起检查。每对象仅保留最多1024B前缀，累计总量用十进制字符串 `inputTotalBytes`；不能用截断前缀重算完整摘要。
- 启用/停用或覆盖代际变化、接入前已 update、异常、对象并发、状态淘汰与自定义 public 方法覆盖都可能造成缺口。缺口不伪装成已知空输入；未经过被 Hook 方法的调用仍是盲区。
- `reset` / 成功终结开启新周期；同一对象内部的嵌套重载不重复累计。复制 ByteBuffer 不消费原 position，原方法只执行一次、返回值/异常不替换。Agent只采集，摘要一致性核验留给 Host。
- 历史 `java-rich/2` 保留原“调用返回后参数采样”语义，不能补回当时未采集的字节；这里是历史数据读取，不是旧执行协议回退。Mac/Cipher 的分段状态不在本次 MessageDigest 修复范围。


## 当前 MessageDigest / Mac / Cipher 统一生命周期

用户批准 Java 目录有界容量从40提高到64。当前 API35 实测54项：MessageDigest12、Mac11、Cipher23、Signature8；目录或选择超过容量明确拒绝（CATALOG_CAPACITY_EXCEEDED / INVALID_SELECTION），不截掉后半段后声称覆盖完整。终结调用的依赖包含同类全部生命周期重载；缺方法、覆盖变化或安装不完整不会给出完整标记。Signature 沿用既有路径，本轮不声称修复其 update 输入链。

- 当前三类生命周期记录生成 `java-rich/4` / `inputScope=jca-update-chain-before-call`。共享 `CryptoInputCapture` 以弱引用对象身份+周期串联，不按线程或相邻记录拼输入。旧 digest-only 执行实现和 Native ABI 已删除；rich/2、rich/3 仅按原语义读历史数据。
- 成功 `init` 关联当前 Key、实际 IV、模式；`reset`、成功终结及重新初始化正确切换周期，Mac 保留已初始化的 Key，重新初始化清除旧上下文。密钥不可导出时不伪造字节。接入前缀、对象并发/淘汰、异常、覆盖变化明确为缺口。
- `Mac.doFinal(output,offset)` 的 byte[] 是输出且方法返回 void；Cipher 的整数返回值和数组/直接ByteBuffer只复制实际写入区域。输入在原调用前复制，流式输出合并 update 与 doFinal，嵌套重载不双计。原方法仍仅执行一次；原返回值、异常与缓冲区位置不改变。
- GCM `updateAAD` 单独关联，不混进明文。`outputTotalBytes/outputComplete/outputTruncated/outputGap` 与 `aadTotalBytes/aadUpdateCount/aadComplete/aadTruncated/aadGap` 分别说明两个流。`initializationObserved/keyBytesPresent/ivBytesPresent` 区分初始化及字节可见性。
- 状态最多128个对象（JVM实际压入141个对象，表仍128个，已保留数组395264B，小于405504B预算，淘汰前缀明确标缺口）；输入/输出/AAD各只保留1024B前缀，Key64B、IV32B，真实累计长度保留。Native富记录编译门禁不超过4KiB；现有128槽统一journal不超过5MiB（Native槽为最大union成员，不因新增AAD扩容）。不把complete=true与truncated=true合读为“已保留完整字节”。
- Host详情/持久化与显式字节导出保留AAD及校验；普通列表、历史列表和live元数据均去掉AAD原始字节。面板显示输入对象/周期、update次数、合并输出以及独立AAD，片段/截断/未知初始化显式提示。历史缺失输入无法补回。

本轮真实注入验收使用同签名自有沙盒的外部无Agent/无自加载APK，以实际 memfd backing ELF 全文件SHA确认全局模块来源，12个受控用例由Host独立重算。范围为当前专用API35设备与已执行的平台Provider，不是所有ROM/自定义Provider的通用承诺。
