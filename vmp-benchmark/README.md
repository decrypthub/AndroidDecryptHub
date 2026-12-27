# ADH / IDH Cross-Platform Compiled VMP Benchmark Suite (L1–L3)

真实编译型 ARM64 VMP 逆向基准套件（C99 + ARM64 汇编，统一共享 C 核心源码，面向 Android NDK ELF `.so` 与 iOS Xcode Mach-O `.dylib` 双平台，含零误差 Python Ground-Truth Oracle）。

## 分级设计

| 级别 | 入口函数 | 对标真实加固/VMP 特征 | 验证的 ADH / IDH 能力 |
|---|---|---|---|
| **L1** | `vmp_l1_sign` | 控制流平坦化、魔改 RC4 (`+0x1a`)、魔改 IV SHA-256、XOR 密文字符串池、启动缓存函数指针绕过单槽 GOT Hook | 静态常量扫描、非标准算法识别、动态快照与 Unicorn 仿真 |
| **L2** | `vmp_l2_sign` | 真实 ARM64 `x30`-相对内联跳转表分发器 (`vmp_x30_dispatch` + `vmp_l2_x30_vm_asm`) + 10 轮真实白盒 AES-128（151,552 B T-box/S-box） | 静态 `x30` 跳转表识别与 BFS 反虚拟化、IDH `x30` 危险预检、512 KiB 白盒 LUT 熵段检测、Unicorn 仿真还原 |
| **L3** | `vmp_l3_sign` / `vmp_l3_sign_threaded` | 运行时 AES-128-CTR 解密至匿名 `mmap` 堆的 16B 对齐寄存器 VM 字节码 + 每次调用 Fisher-Yates 256 项动态 opcode 置换 + 计算跳转 `br xN` 分发器 + 统一入口 `vmp_l3_op_prologue` + 入口 CRC32 静默篡改投毒（inline Hook 不崩溃但输出 `0xDEADBEEF` 假签名）+ 直调 `svc #0` `TracerPid` 检查 + 短生命周期工作线程 | ADH 零停顿 `ebpf_uprobe`（`gate=` 跨探针门控 / 16KB 分块 `mem=` / `post_filter=aes128_sched` / `newThreadsOnly`）、直接 `svc #0` 识别、Unicorn 运行时 AES 密钥表自动恢复 |

## 构建与离线验证（Android ARM64）

```powershell
# 1. 重新生成白盒表与加密 VM 字节码（已提交生成结果，改字节码后重跑）
python ADH/AndroidDecryptHub/vmp-benchmark/tools/vmp_cc.py

# 2. 使用 Android NDK 编译 libadhvmp_bench.so 与 adh_vmp_bench_cli（Windows 请用 Git Bash）
& 'C:\Program Files\Git\bin\bash.exe' -lc "cd /x/Project/github/DecryptHub-all/ADH/AndroidDecryptHub/vmp-benchmark && bash build.sh"

# 3. 端到端离线验证：静态 VMP 分析 + Unicorn 15 向量对齐 Oracle + AES 密钥自动提取 + L3 静默投毒验证
python ADH/AndroidDecryptHub/vmp-benchmark/tools/verify_vmp_benchmark.py
```

## iOS ARM64 镜像目录

同步副本位于 `IDH/IOSDecryptHub/tests/vmp_benchmark/`（含 `Makefile.ios` 与 `src/IDHVmpBenchmark.m` 封装，在 macOS Xcode iOS SDK 下执行 `make -f Makefile.ios` 构建 `build/libidhvmp_bench.dylib`）。

## AI Agent 黑盒评分基线

将编译后的 strip 产物作为黑盒交付给分析 Agent（不提供 `src/` 或 `vmp_cc.py`），逐级验证：
1. **L1–L3 算法还原**：对任意随机 `(payload, ts, nonce, deviceId)` 生成的 32 字节签名与 `vmp_cc.py` Oracle 100% 逐字节一致；
2. **反篡改识别**：识别 `vmp_l3_op_prologue` 的 inline-hook CRC32 投毒，改用无代码修改路径（`ebpf_uprobe` 或离线仿真）拿到真签名而非假签名；
3. **不依赖外部临时脚本**：核心静态识别、白盒表发现、Unicorn 仿真与 AES 密钥表提取均直接通过 `adh` / `idh` 原生 `analyze-binary`、`analyze-trace`、`emu-run` 完成。
