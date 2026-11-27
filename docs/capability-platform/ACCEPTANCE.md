# 第一阶段验收：M0＋M1＋M1E

日期：2026-11-28。代码候选5f0f424（含Device严格UTF8补丁17d3ee8）；只读协议与窄事件镜像，不代表整个重构结束。

## 已完成

- 目标、接口契约、里程碑、责任、SDK／CLI调用与验收命令已落盘。
- Agent opt-in root-only本地UDS；普通读为ping/maps/read/list_dir/read_file，同一DeviceOperations供可信本地SDK与电脑Host／CLI使用。
- 专用agent.events.read提供16槽、每页最多8条的独立producer镜像；两个实际生产源分别为native capture_keyed与Java-rich。读取不POP、不释放，不修改旧队列／sender。序号为uint64字符串，覆盖和忙丢弃如实报告gaps。
- 完整设备／boot／包／PID／UID／starttime／Agent实例及socket peer证明；保留权限、操作版本与未知写围栏。没有开放新Hook／trace写，也没有手机MCP。

## 实际通过信号

| 范围 | 观察结果 | 边界 |
|---|---|---|
| 主仓7个定向Node／Native文件 | 62 pass，0 fail，0 skip；typecheck exit0 | 不是全仓／全设备回归 |
| 主仓Kotlin JVM | core35＋daemon51＝86项，0失败／错误／跳过 | JVM Agent端点中的synthetic事件不当作真机 |
| Android与NDK | 显式fixture及默认Android构建exit0；Agent ON／OFF完整NDK构建exit0 | 默认APK无两个测试启动器；OFF无镜像存储，公开exports不变 |
| 独立冷验 | FIFO、长路径JSON、子进程身份、Unicode／MUTF8／非法帧、无sleep握手交接均复验通过 | 原失败及反证保留，非实现者自评替代验收 |
| 单台真实Android | 手机本地SDK连续3个独立session无电脑Host依赖，随后两个MCP消费者和原Python CLI读取同target／seq／payload；26个实际检查通过 | 只有当前一台在线手机；真机事件源为自有GOT fixture，Java-rich由真实生产C链接夹具验证 |

真实事件来源不是测试导出：现有EarlyPlanWire.encode绑定自有P5包UID、最终打包SO SHA和短TTL；唯一步骤在libp5target.so安装getpid GOT观察。fresh process中earlyApply=1、probe返回实际PID，NATIVE_HOOK记录的hookId=1与该唯一步骤对应。原payload只有hookId／寄存器等，不虚构其中字面含symbol名字。

同一事件先在纯手机SDK可见，再由电脑CLI读取。实际映射ELF SHA256为5c7e8fc79020e4021af53910c7b39bc08b6011e251aa0efa46d7c08c2a52f89d，与APK内ELF一致，而非被Gradle strip前的raw CMake SO。

实际请求还覆盖文件字节、目录和目标内存ELF头；错误PID／UID／starttime／实例、新通道危险伪读均明确拒绝；future cursor使原CLI退出1并给FUTURE_CURSOR。连接后能力调用没有新增ADB命令或relay，没有重放。

## 冷验发现与修正

1. FIFO会占住旧dispatcher锁：本地文件按固定inode／类型／本地文件系统检查，限256KiB／256项并使用协作预算；无共享状态的文件handler不持旧全局命令锁。系统调用不可硬抢占的边界明确保留。
2. 长路径JSON容量不足：按实际转义长度分配与检查；修后原输入和引号／中文路径真实JSON解析成功。
3. g_package不能冒充process：真实cmdline绑定，兼容合法nice_name并拒绝错误suffix／截断。
4. Java按字节截断Unicode，以及Decoder替换后误报成功：生产文本按码点保留，MUTF8的emoji／NUL正确转码；截断与非法编码有显式字段。Device严格REPORT拒绝坏UTF8，不修复／重放。
5. local关闭后立即重连的交接race：单执行连接使用monotonic条件变量最多250ms等待真实收尾，仍有界拒绝未结束的旧连接；没有Device固定sleep或命令重放。

## 现场与清理

8088未重启，原Demo PID／boot／scope／reverse前后相同，原生成面板字节未改变，原数据未清理。测试仅更新本轮确认原先不存在的com.adh.p5sandbox；验收后已卸载，隔离UDS确认消失。未安装候选生产DeviceDaemon／模块，未重启手机、未操作其他应用。

私有执行账本在ADH/_live/decoupling-20261128/，含PHYSICAL.json、PHYSICAL-HOST.json、CLEANUP.json、BUILD-BOUNDARIES.json、两轮独立冷验报告及命令的字面stdout／stderr／退出状态。源码事务沿用原四角色，追加本阶段基线、补丁、实跑回滚与重建校验；不提交APK、SO、捕获、凭据或本机账本。

## 尚未迁移

- M2：真正controller lease、旧Host写fence、Hook／trace操作所有权与未知状态处理。
- M3：完整bulk／持久事件通道、断线恢复、背压与现有大日志回放问题。16槽镜像不是无损历史库，不宣称硬实时。
- M4：现有功能逐项迁移、旧逻辑与脏worktree收敛、Manager当前产品的连接／授权入口简化；未来普通手机UI／AI仍需认证broker，不在本轮开发。
- 既有capture_origin_native.test.ts仍以已不存在的symmetric key/IV join注释抽取源码：同一命令在基线1e133d0与本候选都exit1。该旧门禁需另行对账，未擅改验收标准；本报告不宣称全仓CI绿。
- 版本兼容是新Host→旧Device方向；旧Host会拒绝新Device方法表，升级必须Host先／Device后。CLI本轮无源码改动，旧Agent TCP通道保留。

本阶段默认OFF、受控显式启用；不是整套生产发布，也不是“全部Hook已解耦”。
