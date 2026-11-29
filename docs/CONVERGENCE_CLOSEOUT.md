# ADH 本轮工程收敛 — 2026-11-29

## 已完成的收敛

- 主仓与 adh-cli 均只保留 main；主仓14条非main本地分支和14个旧备份引用已逐项处理。无额外登记工作树、无stash、无开放PR。不是看到主目录干净就跳过分支和运行目录。
- 5条分支由祖先或patch-id确认；其余9条按生产补丁、当前入口及负对照核对，不整批合并M2原型。Host/Runtime收尾补丁已在主线，M2的controller.c/runtime_host/旧socket迁移被当前runtime_control/runtime_gateway替代，不恢复兼容实现。
- 对账发现a858d36里的Unicode拒绝确实漏入当前Device入口。现由AgentRequests.validateUnicode先验证所有键、嵌套值与有界深度，再进入控制/写入校验。配对代理字符保留，孤立代理字符和过深JSON在预留/派发前拒绝；不是只改错误文案。
- 正常Host启动统一到主仓daemon的npm start；私有.env.local保留原数据根和外置捕获目录。Host watch共用数据选择；npm start/npm test先构建同仓面板。daemon/public不再跟踪旧生成HTML。
- panel/build.mjs为每次构建使用并清理独立项目内TEMP；Vite只原子发布完整面板，失败不截断现有成品。修复了受控切换时真实暴露的Windows共享TEMP/esbuild拒绝访问，非仅在验收命令里临时绕过。CI已补齐面板依赖及面板门禁。
- 可操作性门禁原来把授权分类器当dispatcher、只识别单引号import，且豁免已删除的capture_drain。现按真实dispatch提取并用TypeScript预处理imports，保留重复分支/缺失dispatcher/manifest漂移负对照；42项真实raw操作全部可达，0项豁免。原probe/fs/flow、回调闭包和目标无关红线仍执行。MCP文案不再承诺已删除的TCP/POP兼容分支。
- 65份停用源码副本已合为一份外部归档，60332个保留文件逐项重开核对SHA。源副本、可重建缓存和过期安装包共83个目录、72867个常规文件已清理（逻辑1856570943字节）；没有跟随依赖junction删除主仓node_modules。必要证据、原数据库和四角色回滚基线保留，不把数据统称垃圾。

## 验证与实际运行

- Host完整983 pass / 0 fail / 0 skip，类型检查通过；面板292 pass / 0 fail / 0 skip；CLI源码16项通过。core/daemon/manager合计153项，152执行通过，1项既有RootWatch scratch跳过，不冒充全执行。
- 相同Unicode用例：原版1通过/2失败，修改版3通过，独立副本执行原ROLLBACK.sh --convergence后1通过/2失败，重施3通过。1001个原源码SHA全部恢复，原Device APK还原哈希一致；原29个Git引用也在独立bare副本通过同一回滚入口精确恢复。
- 正常启动契约同输入：原版exit1，新版exit0，回滚exit1，重施exit0。已有virtualWindow回归保持原版/回滚0行、新版16行，不改其断言。
- 当前8088由主仓源码启动，HTTP面板SHA等于本地当前构建。Device APK按原Manager证书和采样器SHA重新pin，更新模块并只重启自有闲置Device服务。真实同一沙盒、同一目标/畸形输入从CONTROLLER_HANDLE_INVALID变为INVALID_ARGUMENT；普通无效handle仍返回原错误，未把一切输入都拒绝。
- Manager实际显示ADH运行中与Web UI在线；实际浏览器加解密549、系统800、网络1106条均有可见列表。手机boot、沙盒进程、全局Native载荷、scope和设备身份等原关键字节保留；未重启手机/Zygote、未启停其他APP。原unknown隔离和人工暂停不洗白、不自动重放。

## 分支去向

| 旧分支组 | 当前归宿 |
|---|---|
| device-closeout | 7af23d1、9839c8e、5e6204e，后续采样保全修复已在主线 |
| final-host | 21aa084对应0a466e8；17f5c55后续彻底移除旧通道 |
| final-runtime | 1c536cd对应8350548，包含当前活性抽检间隔修正 |
| host-closeout | 同名生产补丁已集成；文档/父树差异不恢复为并行实现 |
| platform-device-m2 | 当前controller/bulk服务替代原型；唯一漏掉的Unicode机制已按当前入口补回 |
| platform-host-m2 | runtime_gateway与认证Device替代runtime_host/socket重绑，无旧Observer旁路 |
| platform-m234-coherent-candidate | 上述M2原型的集成快照，非另一条待发产品线 |
| platform-runtime-m2 | c7ad610、b3e62f6、71c28f1的当前控制权/独立bulk/精确清理替代 |
| runtime-closeout | c7ad610、b3e62f6、71c28f1、1c59502、95bdf5a、edc7fee |

## 保留边界

本轮收敛不等于发布新的GitHub Release/PyPI版本，也不等于任意ROM/目标/自定义Provider全覆盖。历史捕获、数据库、必要回滚来源及原unknown是保留数据，不是可执行旧兼容层。详细逐命令stdout/stderr、SHA、分支映射与归档索引继续写入本机原四角色，不提交目标数据或编译APK/SO。
