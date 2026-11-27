# M1能力契约（冻结版本1，2026-11-28）

本版本只读；写能力和消耗型事件读取未交付。`compat_probe`实际会dlopen库，已由三方共同从M1移除；不改变旧PC处理器语义。只读并非零分配/零JNI attach，仍须限量、限帧、限时。

## 1. Agent本地适配

- 显式CMake选项 `ADH_AGENT_LOCAL_RUNTIME=ON`；默认OFF，默认兼容行为不变。本阶段仅受控隔离构建开启，不修改loader或全局property。
- abstract UNIX socket：`adh.runtime.<pid>.<starttimeTicks>`。仅root SO_PEERCRED，最多1个本地控制连接；设备服务还必须校验peer PID/UID与所选进程一致。
- 帧沿用Agent格式：4byte BE JSON payload长度＋1byte type=1＋UTF-8 JSON。请求上限64KiB，响应上限768KiB。超限/非法type/无效身份/不完整帧不得截断为成功。超时与忙状态有界。
- 本地与旧Host共用真实单条dispatcher；命令共享状态串行化。Host全局发送锁不得无限阻塞本地回复。本地不重定向capture sender。
- 首帧：`{t:"runtimeHello",protocol:"adh.runtime/1",package,process,pid,uid,starttimeTicks,agentInstanceId,readOps,limits}`。agentInstanceId是每次Agent实例随机16byte的32位小写hex，不用PID代替。
- 请求：`{t:"cmd",id,op,...args,target:{package,process,pid,uid,starttimeTicks,agentInstanceId}}`。target必须精确匹配hello；args不得覆盖t/id/op/target等保留字段。不得依赖松散子串解析而允许嵌套字段覆盖分发。
- readOps唯一冻结集合：`ping,maps,read,list_dir,read_file,got_enum,search,scan_magic,art_dexfiles`。不开放泛型action状态方法，尤其不含write、Hook修改、java_capture、capture_methods、capture_start/stop/drain、qbdi_read(release)。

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
