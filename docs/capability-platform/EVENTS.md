# M1E：独立事件观察切片（开发契约）

目标：给本地SDK与电脑CLI一条真正不依赖旧Host sender的事件读取能力；它不安装Hook、不开放写、不转发capture_drain。此切片不是M2 controller lease，也不是M3完整bulk/持久传输迁移。Agent帧必须是严格UTF-8 JSON；非法UTF-8不得经替换解码当成功。

## 源与内存

- 仅ADH_AGENT_LOCAL_RUNTIME=ON启用；OFF不增加mirror存储／producer操作。
- 从真实capture_keyed入口（旧ring加锁／入队之前）以及report_java_capture构建好JCapRec后、旧trylock之前tee。旧ring满、POP、cap_reset、capture_stop、Host重拨不清镜像。
- 独立固定16槽，每槽保存现有CapRec或JCapRec的有界原记录。复用既有JSON payload serializer，不另写算法分析／去重；继承既有数据截断标志／长度，不声称捕获所有原始字节。
- producer trylock，不等待／JSON编码／动态分配；busy计显式丢弃。新事件覆盖最老槽，累计overwritten。每次观察都分配单调64bit seq，所有wire seq均十进制字符串。给已留存事件分配seq须在锁内，避免消费者推进后又迟到插入旧seq。
- snapshot在独立锁内有界复制（最多16槽）后离锁编码；不取Host全局command锁，不POP旧ring。传输和响应总量仍受768KiB限制。

## Agent扩展

hello的readOps仍是M1五项，另加events描述：protocol=adh.events/1，mode=stateless-cursor，capacity=16，maxPage=8，op=events_read。没有events描述就明确不支持，不将旧Agent想象成具备此能力。

本地额外op events_read，仍用相同帧、target／root／peer／实例校验；args只允许afterSeq（必需0..uint64十进制字符串）、limit（必需整数1..8），不接受负数、溢出或future cursor。不改变旧PC命令manifest。

cmdResult：op=events_read、ok、schema=adh.events/1、afterSeq、nextSeq、headSeq、oldestSeq（无记录=0）、records=[{seq,kind:native|java,payload:既有record对象}]、gaps=[{fromSeq,toSeq,reason:not-retained}]、more、dropped={busy,overwritten}。计数也是十进制字符串。

headSeq为snapshot时已经作出保留／丢弃决定的最高序号。more时nextSeq取本页最后一条记录seq；无more时取headSeq。gaps只覆盖(afterSeq,nextSeq]内确实未留存的序号，不凭累计drop推测逐条原因。snapshot期间新增不改变当前页。两个消费者用相同cursor可重复读未被覆盖的相同事件，不存在共享消费／释放状态；checkpoint归调用者。

coverage明确仅native/TLS/file/system/push_text与Java-rich两个实际capture源；不是所有Agent frame／JNI trace流，不安装Hook。空页只代表镜像当前无已留存观察，不能推断目标未运行或任何Hook已开启。

## Device/Host

新增READ agent.events.read，params严格={target:M1完整target,afterSeq,limit}；复用AgentCapabilities相同scope／包归属／进程前后／peer／实例证明。只转发上述事件op与严格标量参数；agent.request.read仍不允许events_read冒充通用读。只有协商到events扩展才可使用。

Host同既有devices(action=call)→Devices.call→DeviceRpcClient；只校验信封／完整target／cursor范围，不复制事件buffer或分析。CLI不新增编排。响应有界，不把这16槽说成可靠历史归档。

## 完成信号

生产C代码的两个source实际发出事件；两个独立cursor不互相偷取；旧ring满／drain／reset与mirror隔离；覆盖／busy／future／uint64边界／page重复／JSON与帧预算实证。Kotlin/TS/CLI同链拒绝错误target与无扩展。真手机无电脑Host先观察自有fixture生成的事件，再电脑CLI读取同一seq／payload；旧8088/scope/reverse不变。未迁移的完整Hook写、trace、bulk、持久恢复留M2/M3，不抢称全架构已完成。
