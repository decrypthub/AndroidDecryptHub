# ADH / IDH Cross-Platform Compiled VMP Benchmark Suite (L1–L3)

Real compiled ARM64 VMP reverse-engineering benchmarks (C99 + ARM64 assembly, shared C core source, targeting Android NDK ELF `.so` and iOS Xcode Mach-O `.dylib` with a zero-error Python Ground-Truth Oracle).

## Level design

| Level | Entry function | Real hardening / VMP traits modeled | ADH / IDH capability verified |
|---|---|---|---|
| **L1** | `vmp_l1_sign` | Control-flow flattening, modified RC4 (`+0x1a`), modified IV SHA-256, XOR ciphertext string pool, startup-cached function pointer bypassing single-slot GOT hooks | Static constant scanning, non-standard algorithm identification, dynamic snapshot and Unicorn emulation |
| **L2** | `vmp_l2_sign` | Real ARM64 `x30`-relative inline jump-table dispatcher (`vmp_x30_dispatch` + `vmp_l2_x30_vm_asm`) + 10-round real white-box AES-128 (151,552 B T-box/S-box) | Static `x30` jump-table detection and BFS de-virtualization, IDH `x30` danger pre-check, 512 KiB white-box LUT high-entropy segment detection, Unicorn emulation recovery |
| **L3** | `vmp_l3_sign` / `vmp_l3_sign_threaded` | Runtime AES-128-CTR decryption into 16B-aligned register VM bytecode on an anonymous `mmap` heap + per-call Fisher-Yates 256-entry dynamic opcode permutation + computed-jump `br xN` dispatcher + unified entry `vmp_l3_op_prologue` + entry CRC32 silent tamper poisoning (inline Hook does not crash but outputs `0xDEADBEEF` fake signature) + direct `svc #0` `TracerPid` check + short-lived worker thread | ADH zero-stall `ebpf_uprobe` (`gate=` cross-probe gating / 16KB chunked `mem=` / `post_filter=aes128_sched` / `newThreadsOnly`), direct `svc #0` identification, Unicorn runtime AES key-table auto-recovery |

## Build and offline verification (Android ARM64)

```powershell
# 1. Regenerate white-box tables and encrypted VM bytecode (generated results are committed; rerun after changing bytecode)
python ADH/AndroidDecryptHub/vmp-benchmark/tools/vmp_cc.py

# 2. Build libadhvmp_bench.so and adh_vmp_bench_cli with the Android NDK (use Git Bash on Windows)
& 'C:\Program Files\Git\bin\bash.exe' -lc "cd /x/Project/github/DecryptHub-all/ADH/AndroidDecryptHub/vmp-benchmark && bash build.sh"

# 3. End-to-end offline verification: static VMP analysis + Unicorn 15-vector alignment with the Oracle + AES key auto-extraction + L3 silent poisoning check
python ADH/AndroidDecryptHub/vmp-benchmark/tools/verify_vmp_benchmark.py
```

## iOS ARM64 mirror directory

A synchronized copy lives at `IDH/IOSDecryptHub/tests/vmp_benchmark/` (with `Makefile.ios` and the `src/IDHVmpBenchmark.m` wrapper; build `build/libidhvmp_bench.dylib` with `make -f Makefile.ios` under the macOS Xcode iOS SDK).

## AI Agent black-box scoring baseline

Deliver the compiled stripped artifact to the analysis Agent as a black box (without `src/` or `vmp_cc.py`), and verify level by level:
1. **L1–L3 algorithm recovery**: the 32-byte signature generated for arbitrary random `(payload, ts, nonce, deviceId)` matches the `vmp_cc.py` Oracle 100% byte for byte;
2. **Anti-tamper identification**: identify the inline-hook CRC32 poisoning of `vmp_l3_op_prologue` and switch to a code-modification-free path (`ebpf_uprobe` or offline emulation) to get the real signature instead of the fake one;
3. **No external temporary scripts**: core static identification, white-box table discovery, Unicorn emulation, and AES key-table extraction are all done directly through native `adh` / `idh` `analyze-binary`, `analyze-trace`, and `emu-run`.
