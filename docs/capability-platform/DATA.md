# M3 独立数据面与持久恢复（2026-11-28）

本轮实现合同，未实现项不能广告。手机只保留有界传输窗口，不放分析数据库；PC 是日志/索引/分析/产物持久化的唯一业务位置。

## 通道

Agent 使用独立 `adh.bulk.<pid>.<starttimeTicks>` 抽象 UDS，root peer 与完整目标证明同控制面；不争用控制连接的单 active slot，不让大读挤死控制。bulk hello / 请求沿用有界 frame，协议 `adh.bulk/1`。Device 在第二条独立认证 RPC 连接上提供 bounded bulk 方法，不新增未认证 LAN 口；USB/TLS 仍同安装 key pin、challenge、当前 grant 验证。每帧/页复核 scope、目标代际和权限。

Device 方法：READ `agent.bulk.events`、`agent.bulk.read`（memory/file/trace 等实际支持 source 显式协商）；需要准备固定 FD/trace 的 effect 时通过 WRITE prepare，不能把释放/POP藏进读。无实现 source 返回 unsupported，不猜测降级。控制面只返回 descriptor / 有界摘要，MCP 不传无限 dump/trace JSON。

每 chunk 最多 64 KiB 原始 bytes；每流最多一页 in-flight，Device 转发/Host queued bytes 有固定上限。取消 bulk 不等于取消或清白未知控制写。transfer 绑定完整 target、真实 caller、固定 source 版本/offset/长度；file 必须固定 FD/inode、正常文件、拒绝 symlink/device/FIFO/proc/sys，内存读明确 live 非原子快照。trace 读不删除共享 trace；显式 owner release 单独记账。

## 事件与 cursor

Agent 一份 128 槽有界 journal，producer try-lock/有界拷贝，不阻塞目标。M1 16 槽观察语义可作为同一 journal 的最近16条投影，继续 maxPage8，不再重复保留两份全集。bulk 仍每页最多8条且有总字节 cap；每条有 seq/kind/payload，source 是完整 Agent generation。

bulk 页使用已验证 M1 partition 语义：afterSeq/nextSeq/headSeq/oldestSeq 为 canonical uint64 字符串；records 与 gaps 精确覆盖 `(after,next]`，`more`、busy/overwritten 明示。各 consumer 自己持 cursor，不共享 POP；任一 reader 不清理另一方数据。window 外数据丢失必须 gap，不能宣称无限断网无损。

Host 拉取间隔按有无积压自适应（活跃约50ms，空闲有界退避），每 source 一页 in-flight；新数据只在持久 COMMIT 后广播，避免 UI 比落盘更早确认。磁盘失败不推进 committed cursor、不无限积压，控制仍能完成。

## PC 持久事务

唯一源键为 deviceId + bootId + agentInstanceId，并保存 package/process/pid/starttime 证据。唯一事件键 source+seq，同 seq 不同 payload hash 是 SOURCE_CONFLICT，不静默覆盖。单 SQLite 事务完成：验证页 → events/gaps 插入 → durable cursor 更新 → COMMIT。只有成功后下一页才带新 afterSeq；commit 前/后崩溃均以 durable cursor 重连去重。

原 captures 历史与新 event ingest 的投影必须原子或幂等关联，不能 cursor 已提交但 UI 数据永久漏掉。source restart 另建 source，不混 seq；清空当前板块有独立持久 generation，不删除另一 APP/设备数据，不允许 old replay 复活已清空记录。

大产物用临时文件、增量 offset/sha、fsync+rename；checkpoint 仅推进已落盘 offset。最终回传 artifact path/hash/size/target/completeness；短读、缺块、超预算如实失败，不以有文件就成功。

## 旧数据与验证

保留现有 SQLite/JSONL 原字节。启动用 bounded reverse/tail reader 恢复最近有界完整行，不 `readFileSync(981MB).split`；完整导入/导出用 streaming checkpoint，UTF-8 和残尾显式处理。prepare statements 缓存、事务批处理，不能为性能降级 fsync/丢失败数据。

验证两 consumer、重复/乱序/大 uint64、gap/source 重启、commit 前后 kill、磁盘满、背压与控制并行、十万条历史与981MB量级恢复；记录 RSS/时间与原数据保全。真机确认使用的是当前映射 ELF 和新通道，不能以 mock 接口冒充实际产品路径。
