# ADH Feature Status (current summary updated 2026-12-27; detailed historical snapshots below)

> 2026-11-30 current connection policy: after explicitly enabled on the phone, direct connection by IP + port, no computer pairing code/approval/public-key registration, and no ADB dependency; old authorization content is historical only. Current entry see [Connections topic](implementation/CONNECTIONS.md). Target generation, necessary write protection, and unknown-no-replay are retained.

## Current formal release: v3.6.0 (2026-12-28 — VMP `vmp_core` tooling, `root_watch` eBPF V2 / Mode-0, full-stack audit hardening)

Current release, upgrade order, and boundaries follow the [v3.6.0 notes](RELEASE_3.6.0.md) and the release records in PROGRESS.md. ADH v3.6.0 adds 9 shared PC-side VMP analysis/disassembly/Unicorn emulation/Oracle verification tools (`vmp_core/`), `root_watch` eBPF V2 (32KB/64KB chunked reads, range filters, cross-probe gating, `post_filter` key filtering, `"ADHB"` binary frames, and `fallback_perf=1`), Mode-0 out-of-process read-only observation and Android 15 parent-UID `cgroup.freeze` thaw, full-stack audit stability fixes, and the L1–L4 compiled-VMP benchmark loop; matching CLI `android-decrypt-hub 0.9.0` (`versionCode 54`, Binder24, `adh.device/1` `lan-open`). Statuses below with old dates are historical acceptance snapshots.

Doc entry: [INDEX](INDEX.md). Historical release records see [v3.5.0 notes](RELEASE_3.5.0.md), [v3.4.1 notes](RELEASE_3.4.1.md), [v3.4.0 notes](RELEASE_3.4.0.md), and earlier release notes in `docs/RELEASE_*.md`.

> 2026-11-27 user scope convergence: removed Native `EVP_AEAD_CTX_seal/open` continuous capture and method catalogue (native-capture/2); old "AEAD coverage" below no longer means Native capture. Java `Cipher`'s AES/GCM and other common authenticated encryption and Native TLS plaintext capture remain. Historical records are not deleted.

> 2026-11-17 release preparation: source 1.0.0 not yet released/default upgrade, full regression still has failures, cannot make external commitments based on old gates.
> Host recheck 566/566, subsequent targeted 6/6; native GOT 9/9, v01 load passed, but all-module capture_start still times out/unknown.
> Closeout and release blockers see [RELEASE_PREPARATION_CLOSEOUT_2026-11-17.md](RELEASE_PREPARATION_CLOSEOUT_2026-11-17.md).

> **2026-11-16 P4**: LAN TLS, trusted USB pairing, client public-key proof, permission/revocation, and persistent reconciliation verified in isolated real Node↔Kotlin TLS flow. Host **547 passed / 0 failed / 0 skipped**, Android JVM **66 passed**, build/type checks passed; MCP still **93**. After disabling simulated ADB, device-domain query and scope/process/certificate/address RPC can independently go over LAN; actual device effects verified transport via synthetic backend, **real Android JSSE/UDS/SELinux/wireless link and real app/CA effects not verified**. agent/diagnostics/fs/helper/bulk explicitly not migrated, no implicit ADB fallback. Workbook reconciliation, download, and multiple-unknown tested in browser. See [P4_LAN_AUTH.md](P4_LAN_AUTH.md). Delivered in an independent worktree, not deployed to the current field.

> **2026-11-16 P3**: device domain, stable installation identity, capability query, and USB/ADB RPC implemented; Binder/RPC share business and state versions, MCP increased to **93**. Isolated production Kotlin/Node protocol, dual-device, timeout/result tracking, human control, and public CLI paths all tested; Android JVM **61 passed**, Device Daemon build and Manager compile passed. Full Host results see PROGRESS.md. **Physical-device Android UDS/SELinux, real app/certificate effects not yet verified**; LAN/TLS/pairing, agent local routing, bulk, and ADB-only capability migration not implemented, cannot claim USB/LAN full-capability parity. See [P3_DEVICE_DOMAIN.md](P3_DEVICE_DOMAIN.md). Source only in independent worktree, does not replace current instance.

> **2026-11-16 P2**: human task workbench accepted in isolated Host/browser, including task search paging, details/results/download, bounded side-effect logs, config drafts with explicit conflict checks, pause/resume, takeover/handback and unknown. Full Host **525 passed / 0 failed / 0 skipped**; modules and limits see [P2_WORKBENCH.md](P2_WORKBENCH.md). Delivered in independent worktree; original working directory keeps P1, current service and real device not deployed or upgraded.

> **2026-11-16 P1**: unified operation execution layer, SQLite persistent tasks, revision/epoch control, protection against stale human writes, timeout unknown/late evidence, real cancellation state, and minimal panel verified in isolated Host. Public adh-cli also provides run/tasks/control, not yet released or replacing local installation package. Interface/limits see [P1_OPERATIONS.md](P1_OPERATIONS.md); full counts see PROGRESS.md. Source not loaded into current analysis service; new USB/LAN protocol and real-device effects not in this round's acceptance scope.

> **2026-11-16 P0**: Host scope fully retained, MCP/panel shared settings, explicit non-destructive initialization, and independent maintenance implemented and included in isolated regression; details and verification see [P0_HOST_STATE.md](P0_HOST_STATE.md) / PROGRESS.md. Not deployed, current service not restarted, on-device upgrade acceptance not executed; do not treat source state as current running instance state.

> This file answers one question: **what actually exists now, what is verified, what is unverified, and what is not done yet.**
> Verdicts must have rerunnable pass/fail signals; prefer running matched acceptance. `tools/verify_all.sh` currently registers **139 scripts = 43 host + 96 device** (measured 2026-11-29; `verify_v131_root_watch_mem.sh` exists but is not registered, pending decision); this number does not mean the full suite passed this round.
> Specs see `REQUIREMENTS.md`, architecture and schedule see `DEVELOPMENT_PLAN.md`, cross-session progress see `PROGRESS.md`.
>
> ### ✅ 2026-10-01 This round: scope closure + sandbox coupling cleared
>
> 1. **Two "to be confirmed" proposals merged into the main text**: the 10 closure items in `DEVELOPMENT_PLAN §6.9.5` and the 7 wording revisions in `REQUIREMENTS` all confirmed; conclusions written into §6.9.1/§6.9.2/§6.10/§9/§22.3/§20.1 and other corresponding chapters;
>    **the original text of both proposals deleted** (no second plan). The only remaining undecided item is agent TCP `8761`'s trust model (§20.1).
> 2. **9 sandbox-coupled commands actually deleted** (§6.9.5 originally listed 8 + same-shape `file_hook_test`):
>    `crypto_hook_test` `net_hook_test` `file_hook_test` `flow_watch` `detect_watch` `trace_run`
>    `inline_crypto_test` `crypto_probe` `jni_probe`. Their real coupling was not class names (class names always came from commands),
>    but **hardcoding the trigger contract as the target's `run()`** (3 of them even hardcoded `libjavacrypto.so`)—
>    that half invisible to the grep gate.
> 3. **Capability not lost, now provided by real primitives**: continuous capture `capture_start`/`capture_stop` (**newly made MCP tools**,
>    report `installed/attempted/notInstalled` verdict, and **zero first then install** so counts are authoritative) + `java_call`
>    (class/method/args all from command) + `native_hook`(got/inline/sites/vtable) + `got_enum`/`compat_probe`;
>    network↔crypto correlation moved to daemon pure module `daemon/src/flow.ts` (10 unit tests, including cross-thread negative cases and window boundary).
> 4. **Count changes** (each verifiable on site): agent command branches 42 → **33**; MCP tools 69 → **65**;
>    HTTP routes 93 → **84**; `INTERNAL_OPS` 6 → **1**; gate 118 → **117** (eCapture downgraded to experimental script, removed from gate).
> 5. **New red-line gate** (inside `verify_v87_mcp_operability`, **both sides checked**): `com.adh.sandbox` constants in `agent/src` and `daemon/src` = 0, no hardcoded target module names in agent, 9 banned ops must not regress, `capture_start/stop` must use shared implementation `setCapture`.
> 6. **daemon becomes truly target-agnostic**: `SANDBOX` (9 sandbox class names) in `state.ts` deleted.
>
> ### Gate numbers
>
> | Round | Result | Notes |
> |---|---|---|
> | Baseline **before changes** (2026-10-01, local full) | **109 PASS / 5 FAIL / 4 SKIP** | 3 of the 5 FAILs are not product issues: `v87`/`v94` caught mid-edit (agent deleted, route not deleted intermediate state), `v08_xref` is SMB write-back jitter (rerun PASS). After excluding = **112 / 2 / 4**, consistent with 2026-09-30 record |
> | **After changes** (2026-10-01, full) | **114 PASS / 1 FAIL / 2 SKIP** | Same device `aa165071`, on-device agent sha `7ec9834b…` (built and deployed by `tools/build_agent.sh --deploy`; `install_apk_root` also auto-reflashes). The only FAIL is local lack of gradle for `v01`; `v31`/`v32` likewise SKIP due to missing gradle to rebuild module APK |
>
> Existing noise excluded (same both times): `v01` (local missing full build chain under Windows path), `v22_capture` (registered accounting jitter),
> `v31`/`v32` (missing gradle to rebuild module APK)—**`v37`/`v99` are no longer SKIP** (cross-platform process control + cold-start budget, see `tools/lib/verify_common.sh`). Item-by-item history see `PROGRESS.md`.

## 0. Deliverables

> **2026-10-24: v0.6.0 built and released** (local). `injector/zygisk/dist/adh-bundle-v0.6.0.zip`,
> **20,496,578 B**, SHA-256 `f48c61201186e4b24827048a4d6e40c143cdea2ed00bf3cb0eb4865787b3531d`;
> module zip `adh-zygisk.zip` **1,439,054 B**, SHA-256 `5eb1db371efc27c095168aabc1f9648f9f67e39af3eb00d91cb28af2bddbab5e`.
> Same number: `module.prop` v0.6.0/26, `update.json` v0.6.0/26, Manager `0.6.0`/26, Device Daemon `0.6.0`/13,
> `AGENT_VER` `0.6.0`. In-package `libadh_agent.so` (1,127,248 B, `df1b93af…`) and `agent/build/libadh_agent.so`
> **same hash**; `manager.apk` `bb956bf5…` (20,510,012 B), `daemon.apk` `711f915c…` (891,207 B).
> **Build order pitfall**: `build_bundle.sh` only copies and doesn't build the two APKs, so must run
> `cd device && ./gradlew :core:test :daemon:assembleDebug :manager:assembleDebug` first, then `bash tools/build_bundle.sh`.
> This version = **all v0.5.0 changes (v0.5.0 itself was never publicly uploaded) + 5 commits after**: root-side hardware watchpoint
> `root_watch` (w mode / kernel GPR+stack / paging / cooperative stop / generation check), `trace_session` record and query,
> `crypto_evidence` evidence verification, `runtime_diagnostics`, native observation control and ABI hardening, MCP first-connection guide and
> `analysis_guide action=assess`. Device gate and leftovers see §2.8.

> **2026-10-23: v0.5.0 candidate package built** (local). `injector/zygisk/dist/adh-bundle-v0.5.0.zip`, **20,490,741 B**, SHA-256 `c1d5610aed98c6c2ff4f28b0fd00e0f896ced7548dd094e6d2143af4220f5f28`; module zip `adh-zygisk.zip` SHA-256 `e1ba5a9e6457ea6e945f9d80d1bd8d1c5f45f33e2021cb39e3f310de84fcfee0`. Same number: `module.prop` v0.5.0/25, `update.json` v0.5.0/25, Manager `0.5.0`/25, Device Daemon `0.5.0`/12, `AGENT_VER` `0.5.0`; **in-package `libadh_agent.so` and `agent/build/libadh_agent.so` same hash (`3747d68f…`)**—after first packaging, `module_watch` wiring was fixed, so the package is **rebuilt**, and the numbers above are final. **This is what is deployed to `aa165071`'s sandbox/module dirs**; public Release zip not yet uploaded.

> **2026-10-09 addendum**: public repo has released [v0.3.12 flashable pre-release package](https://github.com/decrypthub/AndroidDecryptHub/releases/tag/v0.3.12), including Zygisk module, Agent, Root Device Daemon and Manager; ZIP SHA-256 is `8c09b1ace579b6a4d84bea06523151729f547f12b88eee685cb0a6e351c73695`. This time only build, ZIP/signature/architecture host checks were run, **not flashed to the dedicated root device, no new device gate run**. Old device hashes and device acceptance results in the table below remain 2026-10-01 historical state.

| Deliverable | Source | Status |
|---|---|---|
| `libadh_agent.so` (arm64-v8a, release stripped, **1,084,032 B**, sha `43b1ed21…`) | `tools/build_agent.sh` (**since 2026-10-01 also buildable locally with NDK r29 + cmake, see `HANDOVER §1.5`**) | ✅ Accepted (v01–v79 series + **v102**; rebuilt 2026-10-12 after per-package Hook policy added, `v26_footprint` asserts exactly 5 dynamic exports (JNI_OnLoad + 4 `adh_agent_*`; the "4" previously written on this line is an old number, the script itself has always been 5)). **Evening 2026-10-13 current artifact (1,021,856 B, sha `587bff9f…`)**: removed Java SSL bypass profile, `TrustAllManager`, `bypassKind`. Written to `aa165071`'s module dir (sandbox and module paths same hash). **2026-10-22 (1,084,032 B, sha `43b1ed21…`)**: added `memAfter` post-call window and `java_call` detached execution (new op `java_call_result`), both verified on device on `aa165071`. Signature scan PASS. `v75` / `v42` / `v102` not rerun on this so. `v104` deleted with that feature |
| 2026-10-01 old Zygisk module zip + ADH Manager APK on device (**v0.3.12**; distinct from new 2026-10-09 release package) | `tools/build_zygisk.sh` / `build_bundle.sh` / `flash_device.sh` | ✅ Module zip and APK are from the 2026-09-29 flash (`manager.apk` `e0b2a83d…`, `daemon.apk` `87c2df98…`, `zygisk/arm64-v8a.so` `e565bfdc…`). **agent updated 2026-10-01 to `78d9d20f…`** (local NDK r29 build), written to both device paths: sandbox `…/lib/arm64/libadh_agent.so` (simulated injection) and `/data/adb/modules/adh/libadh_agent.so` (Zygisk injection). This record only describes old device state, does not mean the new Release has been flashed. |
| ~~Optional backend: Frida Gadget~~ | Historical scripts still in `tools/` | ❌ **Retired from product surface** (2026-10-20): Web/MCP no longer show it; `verify_all` no longer runs v30 |
| Optional backend: eCapture | `tools/fetch_ecapture.sh` + `ecapture_capture.sh` | ⚠️ **Experimental script, outside gate** (`verify_v34` manual only); requires kernel eBPF |
| Host capture persistence | `daemon/src/capture_persist.ts` | ✅ per-package jsonl; replayable after restart; clear/export per package (2026-10-20 v0.4.0) |
| HTTP whole-request reassembly | `http_exchange.ts` / MCP `http_exchanges` | ✅ wired + unit tests; **not in verify_all / legacy FEATURE gate table row** — manually verified via REST/MCP |
| Dev-only (not shipped) | `sandbox-app/`, `sandbox-native/`, `tools/`, `docs/`, `daemon/` | — |

## 0.5 Capability distribution

| Layer | Location | Responsibility | Size |
|---|---|---|---|
| **Agent** (in target process) | `agent/` → `libadh_agent.so` | **33 command branches** (after deleting 9 one-shot trigger commands on 2026-10-01): GOT/inline/addr/sites/vtable hook, Java(LSPlant) hook (single method + `hookAll` batch + arg rewrite/return replace/skip/call chain), JNI_OnLoad (including load-time watch)/RegisterNatives/**JNIEnv 228/229 slots**, continuous capture `capture_start/stop/drain`, function and QBDI trace, dex/so/memory dump, maps/memory read-write-search, ART structure enumeration, live object introspection, active trigger, `load_so`, `native_call` (integer+float), `native_backtrace`, `syscall_watch`, lightweight RPC — **capture/execute only, no analysis** | C/C++, artifact 1.0 MB |
| **Host ADH Daemon** (host) | `daemon/` | **95 MCP tools + 117 HTTP route registrations** (recomputed from source 2026-11-29; live list is generated by `/api/mcp/doc` at runtime, hand-copied numbers always drift—earlier 65→78→86/93/94 versions are all outdated): dex parse/index(SQLite)/search/xref, Capstone disassembly and syscall attribution/arg decode, trace summary, syscall summary, unpack orchestration and rebuild, artifact store, HTTP API, MCP server | TypeScript (including 20 unit test files, **180 cases** (2026-10-12 measured `node --test` = 180 pass / 0 fail)) |
| **Device** (phone side) | `device/` | AIDL scope read/write, module status, target process start/stop — **no analysis** | Kotlin |
| **Injector** | `injector/zygisk` | Deliver `.so` into target process (Zygisk via **memfd**, module path doesn't appear in target maps) + pass real package name | C++/Java |
| **Optional backend** | `tools/` (eCapture etc.) | Experimental/debug; **Frida Gadget retired from product surface** (2026-10-20); not shipped | Scripts |

## 1. Tested features (grouped by verify_all scripts)

| Capability | Covering scripts | Acceptance points |
|---|---|---|
| Command channel / protocol framing | v02, v21_frame | 1MB command frame + 16MB dump cross-frame byte consistency |
| Memory and dump | v02_dump, v02_so, v22_capture, **v97(read backend + force-direct-read covers all read commands)** | search/persist/sha256 compare/dedup; under burst `emitted+backlog+dropped==seq` accounted truthfully |
| dex static analysis / repair / index | v03, v04_dexparse, v08_*, v09_methodcode, v12_rebuild, v13_recover, **v95(try/catch code_item)**, **v96(map_list rebuild + layout self-check)**, v29_dexindex, **2026-10-22 `dex_method_code disasm`** | ART structure enumeration, constant scan, xref, bytecode recovery, rebuild and persistent index; **methods with try/catch read the full `code_item` (header+insns+tries[]+handler list) and reconstruct byte-identically**; undecodable items explicitly report `unresolvable` instead of counting as recovered; **rebuild relocates code_item/class_data to end of file and rebuilds map_list** (map now describes the file itself, cost is old copy kept as slack, file grows); `disasm:true` gives real Dalvik disassembly (host-side SDK `dexdump -d`, streaming parse, keep only matched methods, per-method `maxInsns` limit, states clearly when tool missing/head check stale and keeps original bytecode; unit tests include actually running `dexdump` on the repo's bundled bridge dex) |
| Native disassembly / constants / syscall scan | v08_disasm, v08_analyze, v09_cryptoconst, v09_syscall | memory-image disassembly, imports/exports, AES S-box, `svc #0` direct sites; `native_analyze` strings **paged** (`maxStrings`/`stringsOffset`/`minLen`/`maxStringChars`, response carries `stringsTotal`/`nextOffset`/`longStrings`/`scanCapped`)—unpaged a 1.6 MB obfuscated so returned ~19 MB |
| **Variant (modified) algorithm recognition** | **v101** | Recognize by **structure**, not standard constants: MD5 anchored by the unmodified K table, absent init as mutation evidence (and reports "standard init overwritten in place 12/16" (`标准 init 被原位改写 12/16`)); SHA1 anchored **from the other end** (IV in place, round constants changed); permutation tables found by **shape** and drift counted (54). Mutation verdicts **must carry evidence**, and `limits` must state blind spots (runtime-generated tables, mutations that change anchors too). **Also asserts old standard constant scan returns the same algorithm names on textbook and mutated libraries, and on the mutated library falsely reports `MD5-init`** (false positive)—i.e. this capability fills the whole class of misses where "both layers are blind at the same time". Target is a **build artifact** (`fixtures/crypto-variants/` + `build_crypto_variants.sh`), not a buffer the test assembles itself |
| Crypto dynamic capture | v04_crypto, v11_capture, v24_javacap, v26_cryptocoverage | (v04 since 2026-10-01 takes the real path: `capture_start` → `java_call` → `live_captures`) EVP boundary plaintext, rich capture, ECDSA/AEAD coverage (including APS2 packed reloc) |
| TLS / file I/O | v07, v07_flow, v20_file, v25_fsbrowser | (v07 asserts SSL_write/read both sides plaintext marker; v07_flow asserts daemon-side tid+200ms correlation; v20 asserts open path + read/write markers, all via continuous capture) SSL_write/read plaintext and correlation; libc open/read/write capture |
| Anti-detection observation and de-fingerprinting | v05_detect, v69(stealth), v70/v72(sites), v73/v74(vtable) | (v05 since 2026-10-01 reads debug/root/prop from **continuous capture's system class**; **TRACEME neutralization currently has no control surface**—the old `detect_watch` was the only switch, deleted with commands, see `DEVELOPMENT_PLAN §6.9.1` WS-J) target self-audit (anon r-x, prologue compare); after stealth anonExec 2→0; sites keep entry bytes unchanged |
| Java hook (LSPlant) | v42/v43/v52/v53/v65, **v79(stack)**, **v82(hookAll)**, **v83(java_trace digest)** | single method/constructor/inheritance, arg rewrite, return replace, skip original; `stack:true` gives App frame call chain; `hookAll` installs whole class at once (truncation visible) |
| **Java SSL bypass** | Physical-device `aa165071` auto-install record of 2026-10-16 is outdated; since 2026-10-19 switched to command install, this round did not separately retest whether bypass works | `java_hook` `action:bypass` installs handshake verification on `TrustManagerImpl` / `Platform`, `SSLContext.init`, `TrustManagerFactory.getTrustManagers`, OkHttp `CertificatePinner.check`, HostnameVerifier. Not installed at injection. Android 12+ does not hook `SetStatus` and `ClassLinker::RegisterNative`. |
| **Java algorithm capture** | **v104** (`aa165071` passed 2026-10-19) | Only `java_hook` `action:crypto` hooks `Cipher` / `Mac` / `MessageDigest` / `Signature` init, doFinal, digest, sign, verify; observe only, original methods run as usual, records to `jcaptures`. Not installed at injection; only one installer at a time. Disabled algorithm families are not installed. Sandbox `JavaCrypto.javaHookProbe` uses platform Provider (skips this app's `ADH-Intercept`). Gate requires the java channel to capture AES-CBC plaintext and key, decrypt, AES-GCM, HMAC, SHA-256, RSA plaintext, plus `SHA256withRSA` sign (with signature output) and verify (with signature input), and probe return value starts with `ok `. |
| **Multi-process scope (package name covers all processes of the package)** | Physical-device determination (2026-10-13), no standalone gate script | Zygisk `nice_name` is process name; scope/policy/UI use package name; after fix "process name first, package name later" both checked, hard-exclude checks both keys, `hello.package`/`hello.process` reported separately. Device verification: write package name only → main process + `:core` + `:player` three processes all injected and got the same policy; write `:core` only → still only covers `:core` |
| Hardware watchpoint (`hw_watch`) | Physical device `aa165071` 2026-10-22 (arm64 / kernel 5.10) | `perf_event_open(PERF_TYPE_BREAKPOINT)` implemented **in-process**: `PERF_SAMPLE_IP\|TID\|CALLCHAIN` + sampling ring + poll thread; on one hit reports `ip` (the instruction actually performing the write) and kernel call chain and **auto-disarms**; 4 slots, `set/clear/status`. Used to answer "who wrote this buffer"—when the writer is an unexported VM handler, hooks can't find it and instruction-level trace drowns in flattened code. **Platform constraint**: under SELinux Enforcing the app domain gets EACCES from `perf_event_open` (even with `kernel.perf_event_paranoid=-1`), can arm after `setenforce 0`; failure response carries errno |
| native hook | v46, v49, v55, v56, v66, v68, **v84(native_hook_all selection + slot budget)**, **v86(native throttle)**, **v28(inline entry hook)**, **v106(mem window syntax, host)**, **v107(copy at hit time, `aa165071` 2026-10-21)** | inline/addr, soft/hard unhook, register events, float args, 1000x stress; throttle only suppresses events, doesn't change return-value replacement; v86 device `forcedReturn=20/20`. `mem` accepts `auto` (readable pointers among x0–x8, 64 bytes each, max 4, integers skipped) or `x0:64` / `x0+16:32` (x0–x8, max 4 windows, 192 bytes/window, 512 total). Hit thread copies with `process_vm_readv` before the original function runs, emits separate `NATIVE_HOOK_MEM` (paired by `seq`, list under system, title "Function arguments / entry contents" (`函数参数 / 入口内容`)). Bad address reports `unreadable`; throttled hits don't copy. Bad spec refuses install. `auto` has shown preview `x0 64 bytes ADHMEM01...` on `aa165071` sandbox, return value still 48653. v107: window is entry-time `4144484d454d3031` (first byte already XORed before function returns), integer registers report `unreadable`, `siteProbe` still 84, process alive |
| JNI surface | v54, v57, v58, v59, v60, v62, v63, v64, v67, **v90(table-index ABI machine check)**, **v91(field accessors + writable + field digest + wildcard)**, **v92(field digest unit tests/wiring)**, **v93(string+direct buffer entries, host)**, **v90/v91(array two families + create/object array + CallNonvirtual + string/reflection bridge + covers 228/229, host)** | RegisterNatives, JNI_OnLoad (including load-time replace), JNIEnv **228/229 table entries (only remaining item `RegisterNatives` covered by v4.14 entry inline hook)** (99 fixed + 36 field accessors + 31 families ×3: ID lookup / Call* three entry types / strings and direct buffers / **array region read/write whole family** / **array element pin and write-back whole family** / **array creation + length + object array element + AllocObject** / **CallNonvirtual three forms whole family (event carries `via=<class>`)** / **string whole family (including critical pair)** / **reflection bridge `From/ToReflected*`** / `FatalError` / `ExceptionCheck` / reference lifecycle / exception flow / type introspection / monitor and weak refs, indices checked against NDK `jni.h` item by item, see v90; wrapper signatures pinned at compile time by `_Static_assert`; `action:status` supports filtering by `function` (including `installed` keyword) and self-reports `total/matched/emitted/truncated`, full 228-entry table response no longer silently truncated; fixed slots driven by a **single list** for both enum values and name table (v4.82), with **runtime layout self-check**—any enum/table misalignment refuses patch and names the location instead of hooking the neighboring function), Call* three entry types, array write-back, exception preservation |
| Active call / live objects | v45(java_call), v49(native_call), v51(qbdi args), v06(object read/call), **v89(field write)**, **2026-10-22 `java_call detach` + `java_call_result`** | reflectively call Java methods/fields; call native by symbol or address; live object fields **read+write** (write with before/after; **strict parsing**: typo/out-of-range/int overflow all rejected, no more silently writing 0; final field fail-loud; overlong arg rejected not truncated; **field lookup and enumeration walk the superclass chain**, inherited fields no longer report not found). **`detach:true` runs on the agent's own attach thread and immediately returns `callId`**; `java_call_result` queries `running/done/failed` (with `elapsedMs`, result or target exception text; `waitMs` bounded polling; last 16 jobs). Device `aa165071` (JD main process): `Thread.sleep(15000)` startup returns in **87 ms**, during sleep `agent_ping` **3.17 ms**, finally `done elapsedMs=15007`—the synchronous version would drag the whole command channel to timeout. When old agent lacks this op, host errors directly, `detach` is not allowed to be silently ignored. **2026-10-22 addendum**: args support `{"$bytes":"<utf8>"}` / `{"$bytesHex":"<hex>"}` to put `byte[]` into `Object[]` (necessary condition for native dispatcher; passing a String makes target abort on `GetArrayLength`), args JSON limit 2 KiB → **16 KiB**, array return values rendered element by element; with this **replayed one complete JDGuard signature on `aa165071`** (`Bridge.entry(101, …)`, got jdgs in 3 ms) |
| trace | v10_trace, v10_qbdi, **v78(backtrace)** | (v10_trace since 2026-10-01 = `native_hook mode=got` + `java_call` + `memory_read` at event x0 to read argument string) function args/thread/timestamp; QBDI instruction level (dlclose after use); x29 call chain at hook hit + symbolization |
| Memory disassembly (MCP) | v48 | Capstone 5 WASM, absolute address or module+offset |
| Memory scan aiming | **v15/v97 family** (`memory_search`/`memory_scan_magic`'s `minAddr`/`maxAddr`) | Regions outside window are **skipped** not clipped; response echoes effective window (`all` / `lo-hi`) and reports `regionClipped`/`truncated`—partial scan doesn't read like full scan |
| Syscall watch | v50(direct), **v76(attribution)**, **v77(libc+filter)**, **v81(summary+args)**, **v85(syscall_trace assembly)**, **v86(native throttle)** | direct `svc #0` capture; static attribution (223/224 libc sites); filter by name/number installs only matched sites; `syscall_digest` gives caller/count/`paths` histogram and compares runtime x8 with attributed number |
| One-click dump all DEX | v15, v17, **v15(per-dex carrier/real classification + index in same pass)** | ART DexFile enumeration → per-dex dump → SHA-256 dedup → download (REST+MCP); **each dex carries `classes`/`methods`/`carrier` verdict** (decoy shell vs real code), and reuses `ensureDexIndex` to build index in same pass |
| In-process dlopen | v18 | load arbitrary `.so` in target process and resolve symbols |
| Device-side backend (Zygisk/Manager) | v27_zygisk, v32_backend_control, **v75(memfd)**, **v98(Java surface on injection path)** | scope round-trip; backend status/scope controllable and restorable; **agent loaded from memfd** (target maps have no module path, self-attested in target + ELF header) |
| **Per-package Hook policy** (choose algorithm families per App) | **v102** | `scope.json` `policy` section gives each checked App a `CaptureFamilies` (digest / HMAC / symmetric / asymmetric / TLS / AEAD). **Unchecked families install no hooks at all in the target process** (install-time policy, not record filtering); missing section / missing package / missing key all default to "on", so old scope files and old daemon not writing the section stay correct. Policy delivered via companion's `policy <pkg>` one-line flag to agent; agent **only holds it, doesn't install itself** (module names belong to caller, WS-B red line), applied at next install; `skipped` and each family's `-1` in receipt are the evidence. Device `aa165071` two rounds of cold-start acceptance: turn off hmac+AEAD → exactly only these two families skipped; all on → no skip |
| Optional backends | v30 (v34 removed from gate) | official binary + sha256 pinned; eCapture captures plaintext. All **experimental/debug only**, only Zygisk is the official path (2026-10-01) |
| Control plane / MCP / API | v10_mcp, v10_webui, v10_export, v10_events, v19_settings, v33_backends, v35_sessions, **v71(registry)**, **v80(trace digest)**, **v83(java trace)**, **v84(native batch)**, **v85(one-stop syscall)**, **v86(throttle)**, **v87(MCP operability)** | MCP tools callable; registry shape self-check; no browser workbench contract; session cleanup. **MCP connection guide (2026-10-22)**: same three parts as iOS panel—install `pip install android-decrypt-hub`, connect `adh connect <host:8088>`, configure `mcpServers` (`adh mcp` bridges to stdio); `/api/mcp/config` generated from current Host, client never touches HTTP endpoints |
| **`adh` command line** | **v100** | `doctor` (daemon health + **flashed agent version vs this repo source version** pairing + backend matrix) · `target` (resolve the **unique** agent—error on ambiguity instead of silently switching process—and report live facts) · `unpack` (one-click `dump_all_dex` + per-dex classification + `--out` to disk); pure client (only imports `config.ts`, can hit remote daemon). **Every flag proven by effect**: `--port`/`--host` via base URL in error, `--timeout` via "2-second budget really ends in ~2s", `--json` via output shape, `--package`/`--session` via the targets it refuses to resolve, `--out`/`--include-carriers` via files written to disk. It is the **only implementation** of the "find online agent and get session" logic (previously 76 verify scripts each copied one). **`target`/`unpack` device end-to-end verified on 2026-09-29 (2)**: `v100` device **22 checks / 0 problems**, including `target` reporting the unique agent + live facts, `unpack` per-dex classification, `--out` writing every real dex with byte count matching the report. (The "not yet verified" note at the top on 2026-09-28 is obsolete.) **Note this is the dev-side CLI (`npm run adh`); MCP client onboarding uses the other published CLI (see above)** |
| Phone automation (Module X) | Retired, not in acceptance scope | AI agent uses adb directly to operate the phone; ADH no longer provides AccessibilityService, notification reading, phone_* MCP tools, or device input control bridge |
| Injection footprint | v26_footprint, v01 | release stripped + only 4 dynamic exports + no RWX LOAD |
| String de-fingerprinting | **v88**, scan_agent_signatures, patch_vendor_signatures | Own tags/copy/self-name/fixture defaults all zeroed (including DT_SONAME); three places in vendored LSPlant (including runtime dex source name) cleaned by fetch-time patch and machine-checked; remaining Dobby/exports/Java bridge etc. accounted under only-decrease budget; gate carries **negative control** (planted token must be caught) |
| MCP operability / device filesystem | **v87**, v25_fsbrowser, **v89(object_set)** | Every agent op must be reachable from MCP import graph (otherwise state reason in `INTERNAL_OPS`): `fs_list`/`fs_read` share implementation with REST; three probes alive/engine/channel have explicit verdicts (engine `ok` = fired && protRestored) |
| Unit tests (host) | v76, v80, v81, v83, v84, v85, **v86**, **v87** | syscall attribution/arg decode/one-stop assembly, trace summary, backtrace dynsym, Java trace (including three-stage assembly and drain guard), native batch selection, native throttle (default/clamp/reject garbage + install loop real payload), probe verdict and device file read (binary/oversized/truncated/bad base64): **169** `node --test` cases (measured 2026-09-29; old note 121 outdated) |

## 2. Device acceptance results and current leftovers

### 2.8 2026-10-24, Round 57: v0.6.0 packaging and release gate

> Device `aa165071` (PGP110 / Android 15 / SDK 35 / arm64-v8a / KernelSU). This version bumps v0.5.0 → **v0.6.0**
> (versionCode 25 → 26; Device Daemon 12 → 13). Five version points changed together: `AGENT_VER` in `agent_internal.h`,
> `module.prop`, `update.json`, Manager and Device Daemon `build.gradle.kts`; `git grep 0\.6\.0` verifies on site.

| Category | Item | Evidence / limits |
|---|---|---|
| Tested | Build chain | `build_agent.sh` produces 1,127,248 B (`df1b93af…`, stripped, exactly `JNI_OnLoad` + 4 `adh_agent_*` exports); `:core:test` and both APK builds succeeded; bundle 20,496,578 B, in-package `.so` same hash as `agent/build` |
| Tested | Host unit tests / types | `node test/run.mjs "test/*.test.ts"` **415/415**; `tsc -p tsconfig.json` 0 |
| Tested | Full gate | 136 items **121 PASS / 14 FAIL / 1 SKIP**, per-item verdicts in the four rows below |
| Fixed | v100 `adh unpack --out` | **Real defect**: since v0.4.0 `--out` preferred downloading the server bundle zip, so `--include-carriers` **silently failed** (help text still said "write dexes / also download carriers" (`写入 dexes / 也下载 carrier`))—exactly the "declared but not consumed" this script is meant to catch. Changed to "if per-dex entries exist, write per-dex to disk, bundle only as fallback"; after fix 4 real dex all written, `--include-carriers` semantics restored, v100 **PASS** |
| Fixed | Two doctor assertions in v100 | Original assertion required `doctor` exit 0. After version bump, when the target still runs old agent, doctor exits non-zero **by design** (version pairing alarm); the assertion treated environment state as CLI defect. Changed to: must report daemon/pairing/backends, and when exiting non-zero the reason must be like `runs agent X but this checkout builds Y`; `--json` asserts shape plus exit/status consistency |
| Fixed | SKIP reason in `tools/verify_all.sh` | `grep -m1E` is an illegal argument (`-m` treats `1E` as count), causing v126's skip reason to be swallowed as `()` |
| Undetermined / existing debt | Remaining 13 FAILs | Same causes as §2.3, none caused by this diff: large dex > 8 MB request body limit 6 items (`v02_dexrepair`/`v08_xref`/`v12_rebuild`/`v13_recover`/`v29_dexindex`/`v95`); on-device Zygisk module not reflashed for this version 2 items (`v102_policy`/`v103_zygisk_companion`, companion returns one extra `y=0`); UI/report shape and Dobby de-signing budget 4 items (`v10_webui`/`v35_sessions`/`v10_export`/`v88`); needs real target process 1 item (`v05_detect`) |
| Not tested | Zygisk module itself | This version **only built, not flashed** (did not run `flash_device.sh --reboot`), so `v102`/`v103` still judged against old module; rerun these two after flashing |
| Not tested | `v126` native hardware watchpoint | Requires dedicated host with `com.adh.nativefixture` online; this round didn't start that host, script SKIPs on precondition (not failure) |

The sandbox agent on device was refreshed by `v01` to 0.6.0 (session `agentVer 0.6.0`); the 5 running JD processes are still 0.5.0—
**did not restart the user's analysis target**, so `doctor` truthfully reports `runs agent 0.5.0 but this checkout builds 0.6.0`.
This is version pairing working, not a build issue.

### 2.7 2026-10-24, Round 56: low-context status assessment

| Category | Item | Evidence / limits |
|---|---|---|
| Tested | analysis_guide action=assess | Tool still 86; returns stage, facts, gaps, non-conclusions, next steps and identifier checkpoint; reads only current window, at most one 3-second native_hook status, no automatic arm/trigger/replay/restart |
| Tested | Status interpretation and evidence boundary | 10 new scenario tests, covering session selection, timeout/refusal replies, zero hits/filtering/suppression/in-flight, commit not retained, scope and byte-field isolation, missing health/length, writer candidates and capability/budget; Host **415/415**, tsc 0, v71/v87 PASS |
| Tested | Formal client chain | adh mcp → everyday 8088: no session returns choose-session → process_list; specifying an existing target session returns evidence-not-yet-retained, actually only 1 read-only query, includes checkpoint, executedMutations=false |
| Not tested | New AI independently recovering unknown complex sample | Status interpretation and identifier checkpoint are not complete case memory; evidence outside window still unknown, not proven the model can independently recover unknown VM/key initialization |

The everyday Host has loaded this mode. Clients just reconnect to refresh schema and first-connection instructions; no additional tool entry is needed.

### 2.6 2026-10-24, Round 55: remote AI onboarding guide

| Category | Item | Evidence / limits |
|---|---|---|
| Tested | MCP first-connection instructions and `analysis_guide` | initialize returns workflow entry; on demand read start/writer/crypto/trace/stuck, including preconditions, template variable sources, success checks and failure branches; guide performs no target operations |
| Tested | Formal client chain and parameter examples | Locally installed `adh mcp --endpoint` → everyday 8088 measured: **86 tools**, initialization instructions passed through, five guides queryable; saved connection config unchanged; 5 new tests validate all tools/fields/types referred to by templates and public crypto format examples, Host total **405/405**, tsc 0, v71/v87 PASS |
| Not tested | Brand-new Agent independently blind-solving unknown complex sample | Seeing guides and examples does not mean the model will correctly pick threads/buffers, derive keys, or complete unknown VM recovery |

The everyday 8088 has loaded this round's 86 tools; existing clients must reconnect to refresh instructions. No phone-side Agent update or new release.
The 85-tool number from Round 54 below is kept as that round's field record; current entry follows this section.

### 2.5 2026-10-24, Round 53: generic native analysis and evidence verification

Used independent HTTP `18088` / Agent `18761`, on dedicated device `aa165071` / SDK35 / KernelSU / SELinux Enforcing
running the bounded ARM64 self-loading host `com.adh.nativefixture` (shell UID2000, memfd agent).
It only loads into the newly created self process, didn't replace any installed APK's library, didn't restart existing apps.

| Category | Item | Evidence / limits |
|---|---|---|
| Tested | Host tools and wiring | 400 unit tests, tsc 0; v71 registers 85 tools; v87's 38 agent ops all reachable from MCP import graph |
| Tested | native observation control, ABI and four-backend retirement | v125: FP8=204, dual-register return=30, RELRO pointer slot=353; busy uninstall ~1.51 seconds bounded failure then retry; old sites/GOT/hard-inline/vtable stubs late calls no cross-generation/no new events, 16-slot exhaustion explicitly rejected; old agent missing observationControlsVersion rejects non-default new controls before install |
| Tested | `trace_session` record, paging, query, stats, conservative register slicing | v123: real ARM64 random input, independent BigInt expected values, 32,813 instructions all drained; old single packet only 2,183 instructions; capacity=8 and budget=16 both truthfully report incomplete |
| Tested | `runtime_diagnostics` and `root_watch` generation check | v123 procfs/hello starttime consistent; v126 real 2 hardware write events, 33 GPR, 512-byte stack, paging, event limit, cooperative stop, wrong TID rejected |
| Tested | `crypto_evidence` source pairing, primitive verification and private ledger | v124 new seed: 4 combination chains, 6 parameter profiles, 62 records = 54 matched / 2 mismatched / 6 unverifiable; real HTTP MCP save/read/drop also exercised; parameters and pairing basis supplied by input |
| Not tested | New agent deployed this round in installed Android Sandbox / Zygisk target | APK library replacement and sandbox restart rejected by auto-approval; v122 and v70/72/73/74 Android integration assertions not run this round; independent native host can't substitute ART/Java acceptance |
| Not tested | Arbitrary stack arg ABI, C++ exception unwinding, retirement/watchpoints on other ROMs | FP8, dual-register return pass only covers explicitly accepted forms; r/rw/x state still follows §2.4 |
| Half-done | Raw full-path execution recording, full memory taint, automatic unknown VM recovery, private parameter initialization | active-call trace uses virtual stack; in-hook still replays with incomplete context; conservative slicing stops at memory/call/unknown instruction; did not call reference challenge an unknown-binary blind solve |
| Tested | Everyday service loaded new tools (Round 54 addendum) | 8088/8761 switched to current source, actual MCP returns 85 tools including root_watch; 1 existing device session reconnected; real hardware self-check calling prepare from everyday 8088 complete=true, samples=1 |
| Half-done | Release package and target agent update | No version bump, no new bundle, no module flash, no replacing installed App's agent or remote push; everyday Host loading new tools ≠ APK/module agent updated |

Exposed native hook physical slots stay reserved until process exit; sites/vtable RX pages also stay retired.
`slots.retired/free`, `patchesRestored` and `resourcesReclaimed:false` make the budget explicit; exhaustion of 16 slots requires a new target process.
`retiredPages/Bytes` only counts sites/vtable self-managed pages, not a total memory limit including Dobby pool and QBDI.
Full workflow see [ANALYSIS_WORKFLOW.md](ANALYSIS_WORKFLOW.md). This section makes no promise to always solve any equally complex sample.

### 2.4 2026-10-23, Round 52: root-side watchpoint and computation-chain reproduction

| Category | Item | Evidence / limits |
|---|---|---|
| Tested | `root_watch` w, arm64 kernel GPR/stack, Host/MCP prepare/start/status/read/stop | `verify_v121_root_watch.sh` PASS: real hardware self-check, sandbox 2/2 writes, paging, limit, cooperative stop, wrong TID; independent HTTP MCP listener connects real device and real agent metadata, no simulated target/hardware response; Host 353 unit tests, tsc 0 |
| Tested | JD b5/b6 computation chain (local private profile) | New oracle 13/13 each; historical complete requests 12/12, JSON 13/13, plus old-process JSON 6/6; pure offline calculator and parameters in gitignored dir, not product default logic |
| Not tested | root collector r/rw, other ROM/device/library versions | Do not infer other modes/platforms usable from w passing |
| Not passed | root collector x exploration | Can arm, but this round captured no hits, no attribution; not included in pass claim |
| Half-done | Private parameter init/cross-device derivation, everyday 8088 loading new tools, release package integration | Parameter values extracted, initialization not recovered; old daemon restart rejected by auto-approval, 8088 still old service with 81 tools; the 82nd tool only verified in new source/independent listener, helper not in old v0.5.0 ZIP |

in-hook QBDI is still virtual-stack replay then native execution; cannot count a window's unseen writes as complete-path negation.
`memory_read` content is in `b64`; the old helper mistakenly reading `hex` failure doesn't count as memory read failure.
This round only ran matched new acceptance, did not rerun full; the 130-item full result of Round 51 below is historical record.

### 2.3 This round (2026-10-23, v0.5.0) new capabilities and gate

> Device `aa165071` (PGP110 / Android 15 / arm64-v8a / root), agent `f22ed299…` (= `.so` in module).

| Capability | Gate | Device result |
|---|---|---|
| In-hit-point inline trace (`traceInsns`/`traceFrom`) | `verify_v117_inhook_trace.sh` | ✅ PASS (`first[0]` == hooked entry; inline starts from trampoline; no `trace` key when 0 instructions; `+skipOriginal` rejected) |
| Hit-point window read backwards (negative offset) | `verify_v118_negative_window.sh` | ✅ PASS (`x0-8:16` gets the 16 bytes before the pointer, status echoes) |
| Window read **absolute address** ("what is this memory right now") | `verify_v118_negative_window.sh` | ✅ PASS (`reg:"abs"`, address, bytes all correct) |
| **Write watchpoint** `traceWatch` (who wrote this memory) | `verify_v119_trace_watch.sh` | ✅ PASS (hit `strb w9,[x0]`, `addr==buf`, `size 1`, `value 0xbe`; register/absolute both forms; key absent without it) |
| **`oracle` controlled replay + diff** | `verify_v120_oracle_diff.sh` | ✅ PASS (baseline/replay/diff three steps + both parameters enter `sensitive` + empty patch enters `insensitive`) |
| MCP tool surface (81 tools) | `verify_v71_mcp_registry.sh` + surface smoke | ✅ PASS (handshake, schema, description, REST, online session call, error path total 26/26) |
| Host unit tests | `cd daemon && npm test` | ✅ **351 pass / 0 fail**, `tsc` 0 |

**Not tested / known boundaries**: `traceInsns` limit 64k and 300 ms wall clock (whichever first); write watchpoint only covers writes **within this run**; `memAfter` still only accepts register windows; full block-level trace and host query **not yet implemented** (see `PROGRESS` Round 50).

### 2.4 v0.7.0 (2026-11-12) QBDI payload delivery

> Device `aa165071` (PGP110 / Android 15 / arm64-v8a / root), agent `5ea3f25c…` (= `.so` in module), real third-party App `com.uxin.kilaaudio` 1.6.18.

| Capability | Gate | Device result |
|---|---|---|
| QBDI default-off surface | `verify_v129_qbdi_delivery.sh` (section A) | ✅ PASS (`delivery is off` actionable error; `/proc/<pid>/fd` has no QBDI fd) |
| Real target trace after explicit QBDI enable | `verify_v129_qbdi_delivery.sh` (section B) | ✅ PASS (companion delivers fd; `qbdi_trace libc:getpid` → `retval`=target pid, 8 instructions; maps after trace no QBDI) |
| Sandbox no longer bundles tracing library | `tools/fetch_qbdi.sh` | ✅ not staged by default (only `ADH_STAGE_SANDBOX_QBDI=1` explicitly restores old behavior) |

**Known cost**: after enabling, each injected process has one extra fd pointing to `/data/adb/modules/adh/libQBDI.so` at specialization (target can see path via readlink); QBDI runtime mapping ~6MB `r-xp` + RSS +27MB (measured same process); standalone trace `dlclose` releases after finish. When off by default, none of the above exists.

### 2.5 v0.8.0 (2026-11-12) programmable scope + grab-all analysis

| Capability | Gate | Device result |
|---|---|---|
| Scope read/write (`scope_list` / `scope_set`) | `verify_v130_scope_analyze.sh` (host) | ✅ PASS (merge/reject illegal package name/main process selection/tool shape 8/8); device write-disk read-back consistent (7→8 packages) |
| Grab-all analysis `analyze_app` | `verify_v130` + device | ✅ PASS (McDonald's 51s triage; China Mobile 37s, 13 groups HTTP exchange, 163 crypto records) |
| Sandbox APK no longer bundles tracing library | Device `lib/arm64` list after reinstall | ✅ only `libadh_agent.so` + fixtures remain |
| agent signature gate | `verify_v88_agent_signatures.sh` | ✅ PASS (after removing `Dobby` literal from error copy, token 3→2) |
| So reassembly while sandbox not running | `verify_v02_so.sh` | ⏭ SKIP (was FAIL, was environmental false red, changed to clear SKIP) |

**Interface**: `POST /api/analyze-app` and MCP `analyze_app` same source; `GET|POST /api/scope` and `scope_list`/`scope_set` same source. `analyze_app` only accepts installed third-party packages (system packages and ADH's own package rejected), the action of adding the package to scope is truthfully reported in response `scopeAdded`.

### 2.6 v0.8.1 (2026-11-12) first batch of practical pain-point fixes

> Based on real usage records of `X:\DH_Project` (20-item gap list + three rounds of improvement suggestions + 86-tool measurement). Device `aa165071`, agent 0.8.0, target `com.mcdonalds.gma.cn`.

| Capability | Gate | Device result |
|---|---|---|
| `maps_query` (segment filter + address resolution) | `verify_v71` (registry) + device | ✅ PASS (2737 segments; `libc.so` hits 6 segments, truncated truthful; `0x704cca7010` → libc.so + fileOffset 0x10) |
| `oracle action:stability` (determinism check) | `daemon/test/oracle_stability.test.ts` + device | ✅ PASS (`System.currentTimeMillis` replayed 3 times: stable=false, distinct=3) |
| Unified error codes (ten classes, including return-style failures) | `daemon/test/error_codes.test.ts` + device | ✅ PASS (`memory_write` without 0x, `native_hook` missing mode → `code:BAD_ARG`) |
| Default session prefers main process | `daemon/test/session_pick.test.ts` | ✅ PASS (main process preferred, child process only when it is the only one online) |

**Mapping**: `maps_query` ≈ half of DH_Project B3's "segment navigation" (snapshot diff not done); `stability` = B2; error codes = A12; `pickSid` = A10. Still not done: PC history ring / hook event paging (gap list P0-1/2), `entry_capture` (B1), conclusion ledger (B6).

**Full gate (2026-10-23, 130 items)**: suite ran **112 PASS / 18 FAIL / 0 SKIP**. After rerunning each individually:

- **2 caused by this version's changes, fixed and rerun PASS**: `v86` (install signature grew longer → source anchor outdated, changed to assert by parameter name, and added invariant "throttled hits must not trace"), `v87` (`module_watch` in agent **only implemented, not wired into dispatch**, MCP tool actually dead; wired + added to caps, ops 36→37).
- **2 PASS on individual rerun** (suite-internal state jitter): `v04_dexparse`, `v22_capture`.
- **14 unrelated to this version's changes, not fixed this version**, by cause three classes:
  | Cause | Scripts | Notes |
  |---|---|---|
  | Large dex exceeds 8 MB request body limit (`MAX_BODY_BYTES`) | `v02_dexrepair`, `v12_rebuild`, `v29_dexindex` (+ same cause `v08_xref`/`v95`/`v13` pending recheck) | Fixture is a 9,604,000 B real dex, POST back to `/api/dex/*` rejected with 413; **real defect** (real dex is this big), need to relax limit per route |
  | On-device Zygisk module/companion not reflashed with this version's source | `v102_policy`, `v103_zygisk_companion` | companion returned one extra policy family `y=0`, showing device module and source out of sync; need `flash_device.sh --reboot` |
  | UI/report shape and Dobby de-signing budget | `v10_webui`, `v35_sessions`, `v10_export` (report shape), `v88` (Dobby x3 / stage-2 budget) | existing debt on frontend-frozen surface and precompiled Dobby; no overlap with this version's diff |
  | Needs real target process | `v05_detect` | depends on target app's system class continuous capture |



### 2.1 This round (2026-10-01) full gate after changes

> Device `aa165071` (OnePlus PGP110 / Android 15 / arm64-v8a / KernelSU), on-device agent `40024e15…`
> (local NDK r29 build), daemon is this round's source: **114 PASS / 1 FAIL / 2 SKIP** (117 items).
>
> | | Result | Notes |
> |---|---|---|
> | **After this round's changes** | **114 PASS / 1 FAIL / 2 SKIP** | Gate 117 items (`v34` removed); the only FAIL is local environment (missing gradle), 2 SKIPs likewise. **Two more real checks than at round start (112/2/4)**: `v37`/`v99` fixed from "Windows-only process control silently SKIPs" to cross-platform implementation and actually run PASS |
> | Baseline on same device before changes | 112 PASS / 2 FAIL / 4 SKIP (118 items) | In 109/5/4 raw output, 3 non-product issues (`v87`/`v94` mid-edit, `v08_xref` SMB jitter) |
>
> **The only FAIL (not this round's change)**:
> - `v01`: needs full build chain—it runs `build_agent.sh` and `gradlew` itself, local machine has no gradle (agent part buildable locally now, see `HANDOVER §1.5`).
> - ~~`v22_capture`~~ ✅ **located and fixed this round (two-layer root cause)**: the identity previously **always differed by 3455** (reproduced many times, value stable). ① **different accounting basis**—`seq/dropped` is agent **whole process** cumulative, `emitted` only counts **this daemon session**; any restart leaves a permanent offset; ② more hidden layer is **cross-session aggregation**: `capture()` first does `seq++` outside lock then trylock; if sampling lands in the "counted, result undecided" window, that record is neither in ring nor in dropped—an active session self-heals at next sample, but **if the session happens to end at that moment it freezes permanently**; the gate restarts the App per script and accumulates dozens of dead sessions → thousands, reading exactly like silently dropped records (actually none lost). Fix: health reports by **session baseline**, **aggregates only online sessions** (historical residue listed separately in `staleSessions`/`staleResidual`), residual split into `agentResidual`/`agentLost`/`daemonLost` three named classes, agent adds cumulative `drained`, accounting before processing, `/api/captures` top-level fields changed to spread (previously hand-copied subset missed new fields, scripts would "assert on a field they can't see and pass"). After fix 5 consecutive runs exactly hold (including the previously guaranteed-fail condition "restart only daemon, agent cumulative unchanged").
>
> **2 SKIPs (all environment)**: `v31`/`v32` (missing gradle to rebuild Xposed module APK).
>
> Contrast: before changes `v08_xref` flaked red once, this round **PASS** (SMB `_dexes/` write-back race, unrelated to this change; worth recording in `HANDOVER §3` as same-kind pitfall).

### 2.2 Historical: the 2026-09-23 round (kept for comparison)

> `tools/verify_all.sh` actually executed on aa165071 (OnePlus PGP110 / Android 15): **113 PASS / 0 FAIL / 0 SKIP**. PASS means current acceptance scripts pass, not that all roadmap items are implemented.

### Fixed and accepted this round

- QBDI `qbdi_addCodeCB()` used `QBDI_INVALID_EVENTID` as failure sentinel; event ID `0` is valid. After fix both parameterized/non-parameterized QBDI trace and trace digest pass.
- Native hook throttling only suppresses event records, no longer overrides `skipOriginal` / `returnValue` behavior; device v86 is `hits=20, throttled=18, emitted=2, forcedReturn=20/20`.
- Syscall/trace acceptance restarts sandbox before scanning mutable code sites; v50 probe unhooks immediately after probe call; v77 attribution, v80 trace digest, v81 syscall digest, v85 syscall trace all pass.
- v91 JNI acceptance narrows digest time window and unhooks immediately after each synchronous probe returns; field-write digest, string, array region/element and JNI family probes all pass.
- After removing phone automation Module X, current acceptance script list is **34 host + 79 device = 113**; old FAIL/SKIP related to phone automation no longer in product scope or gate.

### Still incomplete or needs decision

- **(2026-09-26 device unpacking practice: fixed)"Memory and dump / dex static analysis" and "JNI surface / Java hook" two groups formerly only passed gate on sandbox self-load path; on device Zygisk injection path there were two silent failure paths, now fixed in agent and verified on device:**
  ① target `prctl(PR_SET_DUMPABLE,0)` (SecNeo/Bangcle default behavior) makes `open("/proc/self/mem")` return EACCES for itself, `memory_read`/`memory_search`/`memory_dump`/`scan_magic`/`art_dexfiles` all fail together — now backed by `bootstrap/mem_read.c`'s **bounds-checked direct read** (SIGSEGV/SIGBUS short guard), fd released per command, each response names actual route; ② when agent loaded from memfd, `dlopen("libart.so")` rejected by linker namespace, can't get JavaVM — now **looks up `JNI_GetCreatedJavaVMs` from memory image** of loaded libart.so, Gadget backend benefits too. Device re-verification: Chaoxing without any workaround can `memory_search` / `art_dexfiles` (14 DexFiles) / one-click `dump_all_dex`, and 13 real dex byte-identical sha256 to manual extraction. Acceptance script `tools/verify_v97_memread_direct.sh` added to gate. Details in `PROGRESS.md` 2026-09-26 (continued).
  Same round also hardened two things: memory scan budget no longer consumed by framework OAT (truncation truthfully reported `truncated`/`regionClipped`), and `dex_repair` no longer returns the whole repaired dex inline (120MB → 160MB base64), instead writes an artifact retrievable by sha.
- **(2026-09-26 found, unattributed)`verify_v72_site_hooks_cross.sh` occasionally FAILs** (`scope=all` site scan reports
  `siteCount:0`, but hooks really installed and hit 3 times; then call with name scope rejected `target already hooked by id 1`).
  · **Unrelated to this change**: `git stash` all changes, rebuild agent, failure form **character-for-character identical**.
  · But it is **intermittent** (passed a whole round afterward, also reproducible on `FAIL`)—"stable failure" was the initial judgment then, does not hold.
  · **2026-09-26 traced clue**: the gap is **constant** (`seq - accountedFor` both times 22), not a race.
    `g_cap_seq` **only increments in native `capture()`** (Java rich capture path doesn't advance it), so not the Java one;
    and `emitted` in invariant is **accumulated by daemon from `ncaps` in drain replies it observed itself**—
    anything drained by **another consumer**, where that path doesn't record count into `capStats`, makes `accountedFor < seq`.
    ✔ **Located and fixed 2026-10-01** (see §2.1): not "who else drains", but **agent cumulative vs session cumulative accounting difference**; `withCaptureSuspended` and one-shot probe commands were deleted along with it.
    Start from here, not from the ring buffer itself.
  · Item 3 (`native_hook` mechanism self-attestation) landed and ran v72 separately: **still needs review**—this round it passed in the 9-item native hook family and passed in the full gate, so item 3 **did not** solve it, and there is **no evidence** it's related.
    Symptom (`hAll = status.hooks[0]` is not the one just installed) looks more like callers indexing hooks by array position while status hooks order isn't guaranteed under concurrent installs; classify as "intermittent, undetermined cause", don't treat as fixed.
- **(2026-09-26 hardened, item 2)Artifact lifecycle**: `dumps` only in memory → after daemon restart all disk artifacts invisible
  (`dumps_list`/download by sha/`dex_index` all answer "none"); `captures/` has no reclamation (measured ~1.27GB one round).
  Now on startup **re-hash adopt** from disk (source marked `disk-reload`, don't invent provenance), and reclaim by new
  `settings.artifacts{maxBytes,maxAgeDays}`—deleting artifact also deletes dex index row (stale index worse than none).
  Policy extracted into pure module `daemon/src/artifacts.ts` with 8 unit tests; acceptance `tools/verify_v99_artifact_store.sh`
  **really restarts daemon**, asserts all 281 artifacts return.
- **(2026-09-26 found)`verify_v22_capture.sh` accounting invariant `emitted+backlog+dropped==seq` occasionally fails,
  gap about 5.5k with stable shape, unrelated to this memory-read change**—with `git stash` removing all changes and rebuilding baseline agent it also fails,
  and in later full regression same day it passes again. Undetermined-cause jitter, recommend separate investigation (capture ring accounting under very high burst).
- v84 native hook batch currently only has host-side acceptance, no device-side batch selection/behavior acceptance yet.
- cdex/041: **decided not to schedule** (2026-10-01, no real sample); DEX rebuild append layout keeps old copy as slack, file grows.
- **Agent TCP `8761` listens on `0.0.0.0` without authentication — pending product decision (unchanged after 2026-09-26 review).**
  Three paths each have tradeoffs: **add token check** (needs protocol handshake change, sync Device Daemon and acceptance),
  **bind `127.0.0.1` only** (minimal change, depends on adb reverse, but removes the "phone browser direct LAN" path),
  **keep as is** (trust LAN). This is a trust-model choice not technical debt, and **change surface spans Device Daemon / Manager /
  adb reverse three places**, so not changed opportunistically in this round's hardening. **Still undecided** (2026-10-01 review unchanged, see `REQUIREMENTS §20.1`).
- Full syscall interception (seccomp/PTRACE_SYSEMU) **decided not to do** (2026-10-01, see `DEVELOPMENT_PLAN §9.1` and `REQUIREMENTS` L3 row): ptrace/seccomp itself is a strong fingerprint.

## 3. Release conclusion

- Current code scope is `libadh_agent.so` + Zygisk/Manager; **only official injection path is Zygisk** (CI uses simulated injection).
  **Frida Gadget retired from product surface** (2026-10-20): Web/MCP/CLI don't show it; historical scripts only in `tools/`.
  eCapture remains experimental/debug, not shipped. Module X retired, AI uses adb to operate phone.
- **Product boundary = `arm64-v8a` only** (2026-10-01 decision); Web UI frozen as read-only viewer;
  full syscall interception not done; cdex/041 needs real sample, not scheduled.
- 2026-10-01 device gate results see §2.1. On 2026-10-09 locally completed Android SDK 36 and Gradle 8.9 wrapper cache, successfully ran Device `:core:test :daemon:assembleDebug :manager:assembleDebug` from public snapshot, rebuilt protocol v13 v0.3.12 bundle, published to GitHub; **this new bundle has not been flashed or accepted** (see `HANDOVER §1.5`).
- Known boundaries: arm64-v8a only (product boundary); **single target max 16 concurrent hook slots** (Java/native counted separately, exceeding fail-loud with release suggestion, see `REQUIREMENTS §21.2`); `-fomit-frame-pointer` third-party libraries may only unwind 1 frame; JNIEnv table covers 228/229 (only remaining item `RegisterNatives` covered by entry inline hook); `FatalError` event best effort; high-frequency events may be throttled/dropped by capture ring; native_call cannot cancel target call after timeout; dex rebuild increases file and memory peak; Agent TCP `8761` has no auth yet; one-click unpack suppresses this package's auto-arm until process restart; `capture_start`'s **zero-first-then-install** semantics means it briefly uninstalls and reinstalls hooks (events from target during this period won't be captured).
