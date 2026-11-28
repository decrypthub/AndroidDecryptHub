> 阶段历史：本文件是 M1 冻结合同，不代表当前默认构建/只读限制或兼容策略。当前 Runtime/controller/bulk 已演进；现行约束见 AGENTS.md 的 Current-only architecture、当前源码契约与 docs/PROGRESS.md。不得据本页恢复实验开关、旧 TCP/POP 或旧客户端兼容。

# M1能力契约（版本2，D06安全收窄，2026-11-28）

本版本只读；写能力和消耗型事件读取未交付。`compat_probe`实际会dlopen库，已由三方共同从M1移除；不改变旧PC处理器语义。只读并非零分配/零JNI attach，仍须限量、限帧、限时。

## 1. Agent本地适配

- 显式CMake选项 `ADH_AGENT_LOCAL_RUNTIME=ON`；默认OFF，默认兼容行为不变。本阶段仅受控隔离构建开启，不修改loader或全局property。
- abstract UNIX socket：`adh.runtime.<pid>.<starttimeTicks>`。仅root SO_PEERCRED，最多1个本地执行连接；新握手最多250ms等待旧serve真实收尾，未结束则拒绝，不重放；设备服务还必须校验peer PID/UID与所选进程一致。
- 帧沿用Agent格式：4byte BE JSON payload长度＋1byte type=1＋UTF-8 JSON。请求上限64KiB，响应上限768KiB。超限/非法type/无效身份/不完整帧不得截断为成功。帧I/O超时与忙状态有界；5秒不是handler执行硬截止，关闭socket不等于停止内核/JNI执行。
- 本地与旧Host共用真实单条dispatcher；命令共享状态串行化。Host全局发送锁不得无限阻塞本地回复。本地不重定向capture sender。
- 首帧：`{t:"runtimeHello",protocol:"adh.runtime/1",package,process,pid,uid,starttimeTicks,agentInstanceId,readOps,limits}`。agentInstanceId是每次Agent实例随机16byte的32位小写hex，不用PID代替。
- 请求：`{t:"cmd",id,op,...args,target:{package,process,pid,uid,starttimeTicks,agentInstanceId}}`。target必须精确匹配hello；args不得覆盖t/id/op/target等保留字段。不得依赖松散子串解析而允许嵌套字段覆盖分发。
- readOps唯一冻结集合：`ping,maps,read,list_dir,read_file`。不开放泛型action状态方法，尤其不含write、Hook修改、java_capture、capture_methods、capture_start/stop/drain、qbdi_read(release)。

## 2. Device能力服务

继续使用 `adh.device/1`，不新增手机MCP。

新增READ：
- `agent.routes`，params=`{package}`。必须是明确允许的APP；仅发现本机真实/开启本地入口的进程，返回目标描述与限制；空结果/未启用不得伪装成已连接。
- `agent.request.read`，params=`{target:{deviceId,bootId,package,process,pid,uid,starttimeTicks,agentInstanceId},op,args}`。target每项必需，deviceId/bootId等于认证设备；前后/proc证明、包归属、scope、peer、Agent实例都要匹配。

M1不注册、不广告 `agent.request.write`。不支持的Agent操作必须先拒绝再派发；Agent与Device双侧白名单是信任边界，不是让Host复制业务编排。

可信本地SDK经既有设备服务认证与DeviceOperations请求，无电脑Host依赖；远程请求也进入同一实现。高频事件/大Dump不通过无限MCP JSON结果传送。

## 3. 电脑接入

Host复用既有MCP `devices(action=call)` → deviceAction → Devices.call → DeviceRpcClient。CLI继续stdio代理Host。新增强类型target校验和文档，不再写一套Python编排或另起MCP服务。Host保留既有CAS/epoch/unknown语义，按设备广告能力决定可用性，不自动回退。

## 4. M2/M3前置条件

写接口只有在Agent级controller lease、旧Host写fence、断开后的未确认状态和精确资源清理可验收后才能加入。单命令mutex不是owner；root也不是重放未知写的许可。事件消费者必须独立租约或非消耗游标，不能转发capture_drain来偷取既有Host记录。

## 5. 冷审修正（D06）

新通道不开放got_enum/search/scan_magic/art_dexfiles：这些现有复杂引擎涉及ELF元数据、全内存扫描或目标VM锁，不能把传输超时当成执行可取消。旧PC处理器和能力清单保留。

本地read_file/list_dir仅支持普通本地数据文件／目录：固定inode、类型及文件系统检查；拒绝最终符号链接、FIFO、设备、proc/sysfs/FUSE/NFS等。读上限256KiB，目录上限256项，truncated如实标注；协作预算不是系统调用硬抢占。这两个无共享命令状态的handler不持Host全局命令锁。maps/read仍依赖目标／内核，不承诺恶意内核、长期缺页或映射锁下的硬执行截止；不自动重试。

身份以真实/proc/self/cmdline为process。显式package必须与真实base一致；兼容现有loader传入的完整nice_name时，必须与完整真实process逐字节一致，不能把子进程伪装成主进程。

文本帧为严格UTF-8 JSON，Device不得替换非法编码后声称成功。本地普通读集合与EVENTS.md的专用事件扩展分开；payload的文本截断／非法编码字段见实际serializer，二进制内容仍按原hex／base64保留。
