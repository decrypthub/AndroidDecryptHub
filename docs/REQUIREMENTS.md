# ADH (Android DecryptHub) — Functional Requirements

## 2026-11-30 New Hard Requirement: LAN-only First Connection

After the phone user explicitly enables LAN debugging, a new PC connects directly using only IP + port; no pairing code, PC approval, public-key enrollment, or USB/ADB is needed. No compatibility with the old pairing protocol. Disabling stops the listener and existing connections. The required target generations, write CAS/controller, and unknown-no-replay are retained.

Current main and the test phone implement this, with the Binder24 companion update; the formal Release is marked separately. See [CONNECTIONS topic](implementation/CONNECTIONS.md) for the actual path and risks. The earlier "trusted USB first pairing" design below is historical and does not represent current requirements.

> **2026-11-29 Status annotation (code alignment)**: After the 2026-11-28 current-only architecture, much of the body text in this specification is out of step with the implementation; module-by-module notes follow. Items marked "target" are unimplemented specification intent and do not represent the current state. Where there is a conflict, this annotation and the code prevail.
> - **Transport**: The Agent TCP `8761`/`adb reverse`/NDJSON/POP system has been removed. The agent listens on abstract UDS (`adh.runtime.<pid>.<ticks>` control + `adh.bulk.<pid>.<ticks>` bulk); the Device Daemon dials in with authentication, and the Host routes via the authenticated Device channel; process generation identity is `starttimeTicks+agentInstanceId`, with no Host sessionId. §20.1 was rewritten along with the port removal. See `proto/PROTOCOL.md` and `capability-platform/CONTRACT.md` for the current protocol.
> - **E/H (native crypto)**: The agent's built-in crypto capture is **Java-only** (`capture.c` explicitly sets nativeCryptoRetired). The EVP/Digest/HMAC built-in continuous capture in §8.4 and the §11 classification system depending on native capture are **not implemented**; the native side keeps only TLS plaintext (SSL_read/write) capture. Java JCA (Cipher/Mac/MessageDigest/Signature, including the streaming evidence chain) is the actual mainstay.
> - **F (files)**: Built-in support covers only open/openat/read/write + syscall/chk variants; delete/rename/mkdir/close events have no built-in implementation.
> - **G (network)**: There is no built-in framework capture for OkHttp/HttpURLConnection/Retrofit/WebView, and no built-in connect hook; the framework matrix is a **target**.
> - **I (Trace)**: What exists is QBDI hit-point trace (bounded per-thread VM) + paged reading + software write watchpoints + hw_watch; the enter/exit event pairs and call tree in §12.1 and DEX instruction-level trace are **targets**.
> - **M (Events)**: Implemented as 4 capture categories (crypto/net/file/system), not a 12-category event bus; detection is derived analysis; user-defined A→B correlation is not implemented (only crypto↔net tid + time window).
> - **O (MCP)**: 100 Host tools plus 9 shared CLI `vmp_*` tools at v3.6.0 (95 measured on 2026-11-29), POST-only JSON-RPC without SSE; naming is snake_case whole words, not dotted; reads need no authentication, writes go through the Host operation layer with `_operation` versions, and control changes / operator-owned actions require the operator credential; the daemon HTTP binds `0.0.0.0`. The §18.2 tool list is seriously outdated; see `/api/mcp/doc` for the live list.
> - **T (object introspection)**: Implemented as reflection read/write/call on a single object via static field access; heap enumeration/objectId/object graph are **targets**.
> - **W (injection)**: Per-package policy is not delivered by the companion `policy` verb — the instance side hardcodes an all-zero policy, and the real policy is overridden by the early-plan/hook-plan-cache system (`injector/zygisk/jni/main.cpp`).
> - **device domain**: agent routing/controller/bulk/files/runtime diagnostics/rootWatch/early+hook-plan cache have been migrated into Device capabilities (the "not migrated" list in the P3/P4 docs is outdated); `host.get/host.set` has been retired. Authoritative capability source: `DeviceOperations.capabilities()`.
> - **Gaps (spec promises not done)**: cdex expansion, pseudo-Java, static function candidate/mnemonic search, CSV export, ARM32 disassembly (Capstone is ARM64 only), user-defined event correlation.

> 2026-11-27 User scope convergence: Native `EVP_AEAD_CTX_seal/open` continuous capture and the method catalog (native-capture/2) are removed; the older "AEAD coverage" text below no longer refers to native capture. Java `Cipher` AES/GCM and other common authenticated encryption, along with Native TLS plaintext capture, remain. Historical records are not deleted.

> **2026-11-21 Analysis page scope**: The desktop side provides app and session summaries, six algorithm categories of settings, five record categories and details, one-click unpacking, and task results. The task window shows persisted records by title, status, and time, and can read saved results. Fine-grained hooks, task control, and execution details use MCP / `adh`. See [P2_WORKBENCH.md](P2_WORKBENCH.md) for the current page scope.

> **2026-11-16 P4 transport/authorization contract**: The phone can listen on LAN TLS only after explicit configuration; first Host pairing goes through trusted USB, TLS pins the installed public key, and the client challenge proof binds device/generation/stream/grant. Every dispatch checks persistent permissions; revocation closes existing streams and restart does not restore them. The device domain has migrated capabilities, with USB/LAN sharing the same implementation; unmigrated capabilities and old routing are explicitly rejected. Disconnect reconciliation only reads actual results and saves evidence, retaining unknown, human control, and the no-replay principle. See [P4_LAN_AUTH.md](P4_LAN_AUTH.md) for scope and verification; no current service or physical-device upgrade.

> **2026-11-16 P3 device contract**: Stable installation UUID/key and boot/daemon generations; device discovery, info/capabilities, scope/process/certificate/Host address are provided by the same device-domain service, with Binder and USB RPC sharing persistent revisions. All remote writes go through Host device-resource control and device CAS; unknown after dispatch is not retried. The new protocol is explicitly separated from existing agent sessions, and unverified ownership is not guessed; LAN TLS, pairing, and legacy ADB capability migration are left for later. See [P3_DEVICE_DOMAIN.md](P3_DEVICE_DOMAIN.md) for scope and verification boundaries. This round does not deploy or change the current analysis site.

> **2026-11-16 P2 human workbench**: Task search/paging, details/results/side effects, human pause/resume, takeover/hand-back, unknown reconciliation, and configuration editing are wired into the same execution layer. Drafts keep the original version, conflicts are checked side by side, explicit rebase keeps only the originally modified fields and does not auto-commit; task status changes use task revision. Default observation does not change AI work. See [P2_WORKBENCH.md](P2_WORKBENCH.md) for scope, compatibility, and verification. This round was implemented in a separate worktree; the current service is not upgraded, and the original static directory retains the P1 commit content.

> **2026-11-16 P1 operations contract**: MCP, REST, public/dev CLI, and the human panel share the same Host execution layer; writes must carry revision/controlEpoch/hostEpoch, and human takeover and modification block old AI operations from continuing to write. Tasks persist and are not auto-replayed; cancellation distinguishes requested from confirmed, and post-dispatch timeout/disconnect retains unknown and late evidence. Operator credentials control takeover; authorization does not trust the self-declared role in request JSON. See [P1_OPERATIONS.md](P1_OPERATIONS.md) for implementation, migration, and boundaries. The user decision allowing the human panel to modify/take over supersedes the historical read-only freeze wording below; Host gates are not treated as physical-device or new-transport verification.

> **2026-11-16 P0 reliability wording**: Updating the scope package list must retain the complete Hook policy/unknown fields; MCP and panel settings share atomic save and per-target application results; module import and history recovery do not delete or trim on-disk evidence. Retention policy is executed via explicit maintenance preview/confirmation; the old text describing automatic disk cleanup at startup/append is corrected by this; memory capacity limits remain. See [P0 Host state note](P0_HOST_STATE.md) for implementation and upgrade path. This round's Host verification does not mean the current service is deployed or physically verified.

> **Product positioning**: **A general-purpose Android runtime reverse-analysis tool** — not a demo, and not a "mobile jadx".
> Applicable to runtime observation/dump/hook/trace of any App, with **practical capability against highly adversarial targets (anti-debug, root/signature detection, code obfuscation, encrypted transport)**.
> **Reference project**: [taisuii/ios-decrypt-helper](https://github.com/taisuii/ios-decrypt-helper) (IOSDecryptHub)
> **Scope of this document**: This document is the **sole authoritative functional specification** (modules A–W; module X, phone UI automation, was retired on 2026-09-23 by product-scope decision). See `DEVELOPMENT_PLAN.md` for development steps and schedule.

---

> **⚠️ v2.0+ hardening refactor (current work surface)**: Modules A–W all "ran through once" in v0.1–v1.0; the former optional phone automation module X is retired, and AI needing to operate a connected phone uses adb directly.
> The current round (v2.0+) is not about adding new modules but about **making every existing path honest** — real hook coverage (Java/inline),
> removing sandbox coupling, truthful ring-buffer reporting, length-framed protocols, persistent indexes, second-generation unpacking, deterministic correlation, etc.
> See `DEVELOPMENT_PLAN.md §6.9` for the authoritative workflow and schedule (WS-A…WS-K / v2.0–v2.6). Three gates: no coupling just to pass tests,
> no arbitrary fallbacks (fail-loud), and red lines untouched. The module specs in this document remain the authority on "what is wanted"; §6.9 is "how to make it solid right now".

---

## Current trace supplementary specification (v4.121, 2026-10-23)

`root_watch` is an optional external root capture backend for module E. The Host manages a separate arm64 helper, adding no analysis to the Agent or Device Daemon/Manager. It only observes one **existing TID** under an explicit session PID/UID and does not claim to cover future threads. perf events save pc, 33 arm64 GPRs, the call chain, and optional kernel thread stacks; no ptrace, function replay, target code patching, or SELinux modification. The Host handles disk persistence, paging, and analysis.

MCP provides prepare/start/status/read/stop; prepare requires a locally built helper and uses a real hardware self-test to prove availability. start validates PID/process name/UID, TID ownership, address alignment, width, and resource bounds: 30 seconds, 2048 events, up to 16 KiB stack per event; read by default returns only metadata, and explicitly expands registers and a stack window of at most 2048 bytes. Loss, throttling, corrupt records, active stop, and the event cap must all be reported truthfully; on finish, disable first and then drain finally. Do not treat asynchronously read heap as a snapshot at event time, and do not silently downgrade a root-path failure into an incomplete QBDI replay.

Acceptance `verify_v121_root_watch.sh`: independent hardware self-test, real 2 writes in the sandbox, GPR/stack, MCP paging, caps, stop, and wrong-TID rejection. Currently only w has been verified on the reference ROM; r/rw are unverified, and x exploration found no hits, so nothing can be promised. The existing in-hook QBDI is still a replay with side effects and incomplete call context; its failure to observe a write cannot be equated with exclusion of the real full execution path.

## General forensics supplement (2026-10-24, modules E/I/V)

- MCP access must provide an entry path a remote Agent can obtain directly: initialize instructions + `analysis_guide`,
  containing prerequisites, call order, parameter templates, variable sources, result checks, and failure branches for start/writer/crypto/trace/stuck.
  Guide reads do not depend on an online target or local repository and do not execute target operations; templates must not be treated as already obtained addresses, threads, or evidence.
  action=assess at the same entry should explain the current facts and return stage, gaps, conclusions that cannot be drawn, and one next step.
  Limiting to the most recent 64 retained records of the current session, with one bounded read-only status query when necessary; do not execute suggestions, do not choose targets on the user's behalf,
  and do not treat missing context/length as complete. checkpoint is used to refresh/hand off identification, not to masquerade as complete case memory.
- `native_hook` / `native_hook_all` / `native_look` share one observation control: `tid`, exact entry `returnAddress`,
  `sampleEvery`, `maxEvents`. Filters decide which calls accept rewriting; sampling, time throttling, and totals only limit observation.
  At rest, `hits = filtered + selected`, `selected = sampledOut + throttled + limited + emitted`.
  `emitted` means only submission to the capture ring; delivery/retention and loss are verified separately.
  Non-default new controls must first obtain `observationControlsVersion>=1` from agent status; an old agent or query failure
  must be rejected before installation, all installation entry points share the check, and a caller's limits or thread filter cannot be silently ignored.
  Unhook cannot use a quiet window to prove that an arbitrarily paused thread has left the thunk: exposed GOT/sites/vtable/hard-inline
  physical contexts are permanently retired, and sites/vtable RX pages are also retained until process exit. The shared 16-slot budget, retired count, and recovery state
  must be visible; exhaustion requires a new target process and does not auto-restart. Only soft-inline can be re-enabled with the same target and stub shape.
- An active `trace_session` call uses a virtual stack, retaining at most 65536 in-module instructions, an execution budget of at most 1000000 instructions,
  and a collaborative time budget of at most 10000ms at instruction level; at most 128 per page. The Host persists and supports queries by sequence number/PC/address range/mnemonic,
  full-record summaries, and conservative register backward-dependency slicing. Execution completion, record completeness, and transport completeness must be separate; truncation cannot masquerade as completeness.
  This path does not cover real App-wide execution or external modules, and does not promise hard interruption of external blocking native calls.
- `crypto_evidence` verifies explicitly paired digests/HMACs, explicit parameter transformations and encodings, distinguishes intermediate stages from final fields,
  and groups by real parameter fingerprints. Missing/truncated/wrong-identity is recorded as unavailable, not as an algorithm mismatch; block-wide byte equality is only a content link,
  not causal proof. Raw bytes and parameters are stored only in DATA_DIR, and the default reply gives provenance and a bounded digest.
- `runtime_diagnostics` requires no agent reply and reads process/thread/freezer/TracerPid read-only via root; checks PID/UID/
  cmdline and generation, and enumerates existing threads. A new hello carries `starttimeTicks`, and `root_watch` independently checks before preparation and after perf is ready;
  old sessions lacking a generation must explicitly state unverified. Diagnostics do not automatically thaw/start/stop the target and do not modify SELinux.

Acceptance is v123 (real ARM64 instruction paging), v124 (Host parameter-change challenge), v125 (native ABI/control),
v126 (real root hardware events). An independent native host covers component behavior and does not equal complete blind solving of Android Apps/unknown obfuscated binaries.

## 0. Relationship to the iOS Reference Project

[ios-decrypt-helper](https://github.com/taisuii/ios-decrypt-helper) is an iOS behavior-monitoring platform that injects a dylib into a target App plus an embedded Web panel. Its capability boundary is limited by the iOS platform, but its product form and engineering approach are worth inheriting.

### 0.1 Capabilities the iOS Reference Project Already Has (we should inherit and surpass)

| Capability domain | What the iOS reference project does |
|--------|---------------------|
| Crypto audit | hook CommonCrypto / Security / OpenSSL EVP, record algorithm, Key, IV, plaintext, ciphertext, call stack; reassemble streaming fragments into complete data |
| File monitoring | hook open/write/unlink/rename, record sandbox file operations |
| System monitoring | hook dlopen/dlsym, record dynamic library loading and symbol resolution; dlsym redirection lets function-pointer calls be captured too |
| Network monitoring | NSURLSession request/response pairing; SSL_read/SSL_write plaintext capture |
| Binary dump | FairPlay unpacking: export decrypted Mach-O |
| Disassembly | Capstone: disassemble by byte/address/function |
| Web panel | multiple tabs, master-detail, live list, search, filter, pause, export |
| MCP Server | Streamable HTTP, 30+ tools (disassemble, query_events, correlate_request, etc.) |
| Health monitoring | fail-loud: hook failure, service abnormality, and disk-write failure are visible in three places |
| Test host | interactive test App + URL scheme automated triggering |
| Floating window | in-process frosted-glass floating window + full-screen log viewer |

### 0.2 Limitations of the iOS Reference Project (Android is not subject to them)

| iOS limitation | Room Android can fully exploit |
|----------|--------------------------|
| No DEX / ART runtime structure exposed | full Dex capture, indexing, smali, xref, on-demand decompilation |
| Mach-O unpacking limited to loaded images with cryptid=1 | dex/so/memory/oat/vdex multi-source dump + unpacking assistance + method body recovery |
| fishhook covers only import slots | PLT/GOT + inline hook + QBDI DBI |
| Extension processes (appex) cannot be dumped from the main process | multiple ClassLoaders, InMemoryDex, full dynamic-loading chain observable |
| Sandbox file paths limited | /proc/self/maps full memory enumeration, arbitrary region dump, magic scan |
| Hard to do instruction-level trace | QBDI instruction trace for specified functions/address ranges |
| HTTP/MCP/analysis all inside the target process | **three-layer architecture**: Agent collects lightly, the adhd daemon does the heavy work |

### 0.3 Architecture Upgrade (core difference from the iOS reference project)

The iOS reference project puts HTTP, MCP, Capstone, and log storage all inside the injected dylib. The Android project uses three-layer separation:

```text
Target App process     libadh_agent.so    hook / trace / dump / capture / lightweight RPC
Separate daemon        ADH Daemon (adhd)  HTTP / WebSocket / MCP / DB / index / cache / scheduling
Browser                Web UI             observation console, search, config, visualization, export
```

**Remember this red line**: inside the target process, only capture, interception, and localization; analysis, indexing, decompilation, display, and persistence all stay in the ADH Daemon.

---

## 1. Product Definition

### 1.1 In One Sentence

A high-capability native agent running inside an Android target process, together with a local daemon (ADH Daemon), a Web UI, and an MCP Server, providing:

- runtime dex/so/memory dump
- Java / native hook and algorithm observation
- function-level and instruction-level trace
- Capstone disassembly and binary analysis
- Dex search, xref, smali / pseudo-Java
- unpacking assistance and algorithm reverse-engineering workflows

### 1.2 Core Selling Points (what users really care about)

```text
Which dex files is the current process actually loading?
Which ClassLoader loaded them?
Which method used this string?
Which method called this crypto API?
What is the real runtime key/iv value?          ← plaintext-boundary observation naturally bypasses encryption and pinning
Was this dex loaded from a file or from memory?
At which offset in libxxx.so is the native function?
Can Hook points be generated in one click?
Can network requests be correlated with crypto calls?             ← map ciphertext back to plaintext and caller
Which anti-debug / root / signature / emulator detections does this App use?   ← anti-analysis behavior observation (module V)
How does its behavior branch once it detects an analysis environment?
Which token / key / config objects are currently alive in the heap?          ← live object introspection (module T)
```

> **First selling point**: hook at the **plaintext boundary** (`Cipher.doFinal` / `Mac` / `SSL_write` / `EVP_*`),
> regardless of what encryption the target uses, whether it is hardened, or whether it uses pinning, plaintext is obtained before the data becomes ciphertext,
> answering "what is inside this ciphertext, what is the key, and who sent it".

### 1.3 What It Is Not

- Not a full jadx replacement
- Not a "universal unpacker"
- Not a whole-process indiscriminate instruction-trace tool
- Not a monolithic so that stuffs heavy analysis engines into the target App
- **No Frida feature-table alignment (2026-10-01)**: capabilities are organized by **analysis problem** — native algorithm recovery / Java state and risk control / TLS and protocol / hardening unpacking, each giving an end-to-end verifiable path; "Frida has it and we don't" is not itself a requirement

---

## 2. System Composition

The program consists of four deliverables:

| Component | Name | Responsibility |
|------|------|------|
| Agent | `libadh_agent.so` | Injected into the target process; executes hook/trace/dump/capture |
| Daemon | `adhd` | Daemon; HTTP/MCP/storage/index/scheduling |
| Web UI | embedded frontend | Real-time observation console accessed via browser |
| Sandbox | `sandbox-test-app` | Automated verification host covering all modules |

Auxiliary deliverables: injection scripts, configuration tools, proto protocol, documentation.

---

## 3. Feature Requirements Overview

```text
ADH (Android DecryptHub)
│
├── A. Process attach and session management
├── B. Runtime Dex management
├── C. Dump Engine (dex / so / memory)
├── D. Java Hook Engine
├── E. Native Hook / libc / linker monitoring
├── F. File and system API monitoring
├── G. Network monitoring
├── H. Crypto algorithm observation and analysis
├── I. Trace Engine (Java / JNI / Native)
├── J. Disassembly and binary analysis
├── K. Dex indexing, search, and disassembly
├── L. Unpacking assistance (including ART structure-level capture, method body recovery)
├── M. Event center and correlation analysis
├── N. Web observation console
├── O. MCP Server
├── P. Self-observation and audit log
├── Q. Security and access control
├── R. Data storage and export
├── S. Target compatibility and interference-resistant capture (diagnostics + resilience)
├── T. Runtime Object Inspector (live object introspection)
├── U. Non-standard runtime identification and extension points (Flutter / Unity / RN)
├── V. Anti-analysis behavior observation (debug / root / signature / emulator / integrity detection)
└── W. Injection backends (Zygisk + Gadget direct load + simulated injection)
```

Each module below describes "what it does", "what it sees", and "where the boundary is".

---

## 4. A — Process Attach and Session Management

### 4.1 Agent Injection

**Function**: load `libadh_agent.so` into the target App process. See **module W** for detailed backends and packaging.

**Injection methods** (covering both root and non-root paths; the user chooses by environment):

- **Root path — Zygisk module** (mainline, early inject): loaded early after zygote fork with the Zygisk module, getting ahead of the target's anti-debug arming.
- **Simulated injection** (main development/CI path): `sandbox-test-app` itself `dlopen`s the agent, so all modules can be verified without physical-device adversarial conditions.
- ~~Frida Gadget direct load~~: **retired from the product surface** (no longer an official injection backend; Web/MCP do not show a load entry).

The Agent must support both bootstrap entry points with consistent behavior: loaded by an injector (`JNI_OnLoad`/constructor) and actively loaded by the Host (exporting the single entry `adh_agent_start()`).

**Functional requirements**:

- After injection, automatically connects to the `adhd` daemon
- Reports process identity: `pid`, `uid`, `packageName`, `processName`, `ABI`, `Android version`, `start time`
- Supports multi-process Apps: each process has its own session, managed uniformly by adhd
- Supports attach / detach: the user selects the target process from the Web UI
- Agent crash does not affect adhd; after restart the Agent automatically reconnects and restores session metadata

### 4.2 Session

**Function**: the complete context of one "observation task".

**A Session contains**:

- target process info
- captured dex list
- loaded module list
- active hook rules
- trace task status
- event stream cursor
- dump artifact index

**Functional requirements**:

- Supports session recording and replay (event timeline viewable offline)
- Supports multiple sessions in parallel (multiple Apps / processes)
- Session data persists in adhd; disconnecting the Agent does not lose captured data

---

## 5. B — Runtime Dex Management

**Function**: answer "which dex files the current process actually loads, where they come from, and who loaded them".

### 5.1 Dex Source Types

| Source | Description |
|------|------|
| `BASE_APK` | classes.dex / classesN.dex inside the installation package |
| `SPLIT` | dex in a split APK |
| `DEX_CLASS_LOADER` | external dex/jar/apk loaded by `DexClassLoader` / `PathClassLoader` |
| `IN_MEMORY` | `InMemoryDexClassLoader` loaded from `ByteBuffer` |
| `MEMORY_SCAN` | dex magic discovered by `/proc/self/maps` or heap scanning |
| `ART_DEXFILE` | located via ART internal structure association (advanced) |

### 5.2 ClassLoader Tracking

**Function**:

- Record the complete ClassLoader tree (parent chain, creation timing, associated dex)
- Bind each dex to `class_loader_id`
- Class-loading events: on `loadClass` hit, record class name, ClassLoader, dex source
- Web UI displays a ClassLoader topology map

### 5.3 Dex Identity and Deduplication

**Function**:

- Compute `sha256` for each dex as its unique identity
- Merge display of identical-content dex from different sources, retaining multi-source labels
- Record: `size`, `captured_at`, `load_path` (if any), `source` type

### 5.4 Dex List Display

The Web UI "Dex Browser" must show:

- dex name / hash / size / source / ClassLoader / capture time
- how many class / method / string it contains
- index status (not indexed / indexing / indexed)
- actions: view / download dump / index / search

---

## 6. C — Dump Engine

**Function**: obtain real binary content from runtime, not limited to disk files.

### 6.1 Memory Maps Management

**Function**: unified abstraction over `/proc/self/maps`.

```text
MemoryRegion {
  start, end, perms, offset, dev, inode, pathname
  type: heap | stack | anon | dalvik | dex | oat | vdex | cdex | so | apk | ashmem
  tags: []
}
```

**Capabilities**:

- Enumerate all memory segments
- Filter by permission: r-- / rw- / r-x / rwx
- Filter by type: heap / so / dex / anon etc.
- Search by path keyword
- Read a specified address range (with permission check)
- Export a maps snapshot

### 6.2 Magic Scan

**Function**: scan a specified region or the whole process for characteristic magic.

| Magic | Recognized object |
|-------|----------|
| `dex\n035` ~ `dex\n039` | DEX |
| `cdex` | Compact DEX |
| `ELF` | executable / shared library |
| `PK\x03\x04` | ZIP / APK / JAR |
| `oat\n` | OAT |
| `vdex` | VDEX |

**Output**: list of hit addresses, owning region, context preview (N bytes before and after)

### 6.3 Dex Dump

**Triggers**:

- Manual: user specifies a dex or address to dump in the Web UI
- Automatic: on `DexClassLoader` / `InMemoryDexClassLoader` load
- Event: linked dump when a crypto API / target method hits
- Scan: one-click dump after a magic scan hit

**Post-dump processing** (performed in adhd):

- sha256 deduplication
- dex header repair (`file_size` / `checksum` / `signature`)
- validity check (whether `code_item` is readable)
- automatic entry into the index queue

### 6.4 SO Dump

**Types**:

| Type | Strategy |
|------|------|
| File-backed | maps has a pathname → copy the source file directly |
| Memory-backed | reassemble segments by ELF program header |
| Repair | concatenate r-x / r-- / rw- segments and repair the ELF header |

**Metadata output**:

- module name / base address / load bias
- segment list
- dynamic symbols / imports / exports
- strings section extraction
- executable segment hash

### 6.5 Generic Memory Dump

**Function**:

- Dump any region by `start + size`
- Dump around a string (hit address ± N bytes)
- Dump around an object address (Java object / native pointer)
- On call-stack hit, automatically dump memory around the current thread stack
- Dump after keyword search in heap / anon regions

### 6.6 Dump Artifact Management

**Function**:

- Artifact list: type (dex/so/region/maps), size, hash, time, trigger reason
- Download / delete / re-index
- Association with session
- Batch export as zip

---

## 7. D — Removed

This module is not on the v1 product surface; the historical design is kept only in `docs/archive/`, with no code, Web UI, MCP, or tool entry.

---

## 8. E — Native Hook / libc / linker Monitoring

**Function**: observe native-layer behavior and clearly label event source and coverage boundaries.

### 8.1 Hook Backend Abstraction

```text
HookBackend
├── PLT/GOT hook          — import-table calls
├── inline hook           — arbitrary address
├── linker monitor        — dlopen/android_dlopen_ext
├── dlsym monitor         — symbol resolution (including redirection)
├── syscall trace         — syscall level (optional)
└── QBDI instrumentation  — DBI level
```

**The UI must label the source**: `Java API` / `libc` / `syscall` / `DBI` / `may miss direct syscall`

> Implementation status (v4.6 / v4.9 / v4.15 / v4.31, verified on physical device `aa165071`): both inline hook and active call cover **two register banks**. Hook events add `fp:{d0-d7, s0-s7, q0hi-q7hi}` to `x0-x8/x18` (float arguments fill only the low 32 bits; the event gives both double/float readings and **does not guess** — which one the caller used must be determined from the target signature). Argument rewriting currently supports only x0-x7 integer slots; FP arguments are read-only. `native_call` actual arguments are typed `f:<float>` / `d:<double>` (the same FP register sequence: the i-th FP argument goes into d_i, float fills only the low 32 bits, i.e. s_i) and integer/pointer tokens (x0-x7), each bank limited to 8 (the 9th errors directly, verified in v68). **Only when FP arguments are used** are `fpResult`(d0 raw 64 bits) / `fpResultDouble`(%.17g, exact double round-trip) / `fpResultFloat`(%.9g) + `returnBank:"d0"` + `x0MayBeStale:true` returned: a double return fills d0, a float return fills only the low 32 bits of d0 (s0), while `result`/`resultDecimal` are the integer bank's x0 and are the answer only when the target really returns an integer. 128-bit / vector / struct returns and stack-passed arguments are out of support scope and **currently neither detected nor warned** (not parsed; the caller judges by signature).

### 8.2 libc / bionic Monitoring

| Function | Recorded content |
|------|----------|
| `open` / `openat` | path, flags, fd, return value |
| `read` / `write` | fd, length, data digest |
| `pread` / `pwrite` | fd, offset, length |
| `close` | fd |
| `fopen` / `fread` / `fwrite` / `fclose` | path, mode |
| `access` / `stat` / `lstat` / `fstat` | path / fd |
| `mmap` / `munmap` / `mprotect` | address, size, permissions |
| `connect` / `send` / `recv` / `sendto` / `recvfrom` | fd, address, data digest |

### 8.3 linker Monitoring

| Function | Recorded content |
|------|----------|
| `dlopen` / `android_dlopen_ext` | path, flags, handle |
| `dlsym` | handle, symbol, resolved address |
| `dlclose` | handle |

**dlsym redirection** (inherited from the iOS idea):

- For already-hooked native symbols, `dlsym` returns the wrapper address
- So indirect calls through function pointers can also be captured
- Boundary: if the target cached the function pointer before Agent injection, it cannot be redirected

### 8.4 Native Crypto Library Monitoring

> **Current status (2026-11-29 annotation)**: The agent's built-in crypto capture is **Java-only** — native built-in capture has been retired entirely
> (`agent/src/capture/capture.c`: capture_start does not install native crypto wrappers, comment
> "Crypto collection is Java-only / nativeCryptoRetired"). The native symbol table below is an **unimplemented specification target**
> and does not represent current status; the only remaining built-in capture on the native side is TLS plaintext (`SSL_read`/`SSL_write`, see §10).
> To observe native crypto, the current approach is explicit `native_hook` (got/inline/sites/vtable) hooks placed manually.

**(Target, unimplemented) OpenSSL / BoringSSL**:

```text
EVP_EncryptInit_ex / EVP_DecryptInit_ex / EVP_CipherInit_ex
EVP_EncryptUpdate / EVP_DecryptUpdate / EVP_CipherUpdate
EVP_EncryptFinal_ex / EVP_DecryptFinal_ex / EVP_CipherFinal_ex
EVP_CIPHER_CTX_ctrl
EVP_DigestInit/Update/Final
HMAC_Init/Update/Final
```

**Java JCA** (implemented, captured in-process by injection — this is the only built-in crypto capture surface at present):

```text
javax.crypto.Cipher            init / update / doFinal (including updateAAD, streaming evidence chain)
javax.crypto.Mac               init / update / doFinal
java.security.MessageDigest    digest / update
java.security.Signature        initSign / initVerify / sign / verify / update
```

Record algorithm name, operation (encrypt/decrypt/mac/digest/sign/verify), key, iv, input, output, into the same `jcaptures`. The original method executes as usual. Streaming events carry object/flow id, input/output/AAD totals, update count, and init/doFinal flags. This depends on the optional LSPlant backend (`ADH_HAVE_LSPLANT`); without the backend, `java_capture` explicitly fails with `JAVA_BACKEND_UNAVAILABLE`.

**(Target, unimplemented) Other native**:

```text
AES_encrypt / AES_decrypt
MD5_Update / SHA1_Update / SHA256_Update
RSA_public_encrypt / RSA_private_decrypt
```

### 8.5 JNI Monitoring

| Monitoring point | Recorded content |
|--------|----------|
| `RegisterNatives` | class, methods table (name/signature/fnPtr) |
| `Call*Method` family | class, method, arguments |
| `NewStringUTF` / `GetStringUTFChars` | string content |
| `GetByteArrayElements` / `SetByteArrayRegion` / `GetByteArrayRegion` / `ReleaseByteArrayElements` / `Get|ReleasePrimitiveArrayCritical` | array data digest (including final content after in-place write-back) |
| `FindClass` | class name |
| `GetFieldID` / `GetStaticFieldID` | owning class of field, name, signature |

> Implementation status (v4.18 / v4.19, verified on physical device `aa165071`): JNI monitoring is implemented via **JNIEnv function-table slot hook** (replacing table entry pointers, not patching function bodies) — implemented `RegisterNatives` (v4.14), `FindClass` / `GetMethodID` / `GetStaticMethodID` / `NewStringUTF` / `GetStringUTFChars` (v4.18), `GetFieldID` / `GetStaticFieldID` / `GetByteArrayElements` / `SetByteArrayRegion` (v4.19). Member ID events carry the owning class (`<class>#<name><sig>`), array events carry length + bounded hex digest (first 24 bytes).
> The `Call*Method` / `NewObject` families (v4.24–v4.27) are wired in across the three entry points + all return types: **varargs / V / A**, 76 slots total, installable/uninstallable at once with `function:"*"` or a prefix wildcard (`"CallIntMethod*"`); in status, besides `installed/active/hits/dropped/slotValue/original`, each slot also gives `last` (most recent event text), so it can still be checked when target traffic flushes the capture ring. All three must be installed: the NDK C++ `JNIEnv_` inline wrappers actually put arguments into a `va_list` and call the `...V` entry, C code calls the varargs entry, and generated code often calls the `...A` entry — hooking only one misses an entire class of callers. Events give `class#name(sig)` and actual-argument rendering (string/integer/long/float/object pointer, up to 6 arguments), and member names are looked up via reflection from `jmethodID` (`runtime/jni_method_names.c`, with mid cache and scan cap).
> load-time `JNI_OnLoad` (v4.30): `jni_onload watch module=...` installs dlopen/`android_dlopen_ext` hooks and patches when the module is just mapped and before the VM calls `JNI_OnLoad`; `skipOriginal+returnValue` can **replace** this load-time call (verified on device: the plugin's own JNI_OnLoad count stays 0 while `System.loadLibrary` still succeeds).
> Boundary: only calls **through the JNIEnv table** are observed (the normal usage of native libraries); ART internal C++ direct calls bypass the table; other families such as `CallNonvirtual*` / `CallByte|Char|Short|Float|Double*` can be added by the same mechanism. Each slot has a 256-event cap, after which only `dropped` is incremented; ring entry uses the existing try-lock.
> Measured on device (`aa165071`): debuggable apps enable **CheckJNI**, in which case the replaced table entries are CheckJNI wrappers (original still carries checks); the wrapper must first park the caller's pending exception before doing its own reflection calls, otherwise it swallows the target's `NoSuchMethodError` / `NoSuchFieldError` (A/B verification of same values with/without install/uninstall in `tools/verify_v60_jni_env_preserve.sh`). Conversely, illegal usage such as calling `GetMethodID` under a pending exception is aborted directly by CheckJNI and is out of support scope.

### 8.6 Direct Syscall Coverage (graded)

Gray-market/hardened apps commonly use direct `svc` instructions to bypass libc/PLT hooks. Complete interception is not promised; it is closed down by level:

| Level | Capability | Boundary |
|------|------|------|
| L0 declaration | libc/PLT/inline hooks may miss direct syscalls; UI clearly labels event source | default |
| L1 detection | scan executable segments for `svc #0` instruction hot spots, identify high-frequency syscall wrappers, output a list of functions suspected of bypassing libc | static, safe |
| L2 observation | use DBI to record registers before/after syscall for a specified function/address range, weakly correlate with file/network events | requires specified range |

| L3 high-risk experiment | SVC patch / seccomp-unotify / PTRACE_SYSEMU | **Decided not to do (2026-10-01)**: ptrace/seccomp are themselves strong fingerprints, conflicting with the low-detectability goal; attribution needs are covered by L1/L2 svc-site hooks. Re-evaluate only if an authorized scenario appears where "all syscalls must be seen and detection does not matter" |

> Implementation status (v4.117, **implementation + host unit tests + physical-device gate complete**): **in-hook inline instruction trace `traceInsns` / `traceFrom`**. The problem being solved is that the origin of inputs cannot be fully seen: a target's key state is often **request-scoped** (interpreter frame, descriptor, argument vector); if arguments are captured first and traced afterward, by the time the trace runs that memory has already been freed (on the JD case this route died three times). So the trace must run **at the hit instant, on the target thread**. Semantics: with `traceInsns: N` (0 = off, default), each event emitted by that hook gets an extra `trace` child object — **in the same record**, not emitted separately (separate emission would rely on seq pairing, and the memAfter lesson is "one more record means one more way to pair wrong"); with `traceInsns: 0` the event has **not even the key** ("not enabled" and "enabled but saw nothing" must be distinguishable). `traceFrom: x0..x9 | x29 | x30` uses the **code address** in that register as the start (default is the hooked entry); it is **mutually exclusive** with `skipOriginal`/`returnSet` (tracing runs the original, and those two exist precisely to stop it running). `trace = {insns, seen, stopReason, start, stopPc, capped, error?, mnemonics[{mnemonic,count}], first["0x…: insn"]}`, `stopReason ∈ completed | instruction-budget | time-budget | ran-away | left-range | did-not-run | reentrant`. Implementation constraints (red lines): **per-thread VM** (`pthread_getspecific`, **never introduce a global lock** — hooks hit concurrently, and a global lock is an invisible bottleneck on the target); none of the three guards may be omitted (instruction budget / 300 ms wall clock / exec-range), and the exec-range snapshot changes to **immutable publication + atomic pointer swap** (concurrent runs read it simultaneously); for inline hooks the entry is our own branch, so it starts from the Dobby trampoline and adds the function's module to the instrumentation range (otherwise `did-not-run`); `pc == lr` stops first in PREINST, and when nothing matches it reports `left-range` rather than falsely claiming `completed`; in-thread reentrancy is rejected with `reentrant`. The cost is documented in `agent/src/trace/qbdi_trace.h`: the traced function is **executed** (each hit runs twice), stack and floating-point arguments are not guaranteed, and the VM stays resident per thread. Host: `normalizeTraceInsns`/`normalizeTraceFrom`/`nativeTracePayload` (the default payload **does not carry** these two keys, unit-tested), `native_look read` merges trace into one line, `nativeHookIdentity`'s head window 4096→16384 hex (a traced event is ~3 KB, so `seq` would fall out of the old window). Verification: `daemon/test/native_hook_trace.test.ts` 6 cases + 1/2 added for identity/native_look (330→**339** passed, `tsc` 0); `tools/verify_v117_inhook_trace.sh` (device) asserts for a sites hook with `traceInsns:32` that `first[0]` address **== hooked entry**, that the inline hook starts from the trampoline and can jump back into the function body, that `traceInsns` default has **no** `trace` key, that `traceInsns+skipOriginal` is rejected, that the return value is unchanged across two runs, and that the target survives; regression `v110/v115/v10_qbdi/v113/v107/v114` all PASS.

> Implementation status (v4.120, **implementation + host unit tests + physical-device gate complete**): **controlled replay + differential** `oracle` (MCP tool). This is the primitive that turns "unknown arguments" into a "small search space", and this round verified it as a "must have" — every real protocol analysis had to hand-write it (assemble an argument array, replay, compare two captures), and it is very easy to get wrong (editing the wrong field, polluting the template, a call dragging the session to death). Semantics: `record` calls the target's own facade once with a **detached java_call** and saves **the arguments from that call** as a template (a blocking method occupies only one thread, not the session); `extract` specifies value paths to observe in the reply (default `result`; path walking **parses JSON-like strings first**, so `result[0].b5` works for a facade "returning a JSON string"); `replay` applies patches to the **recorded arguments** and runs again (byte payloads remain `{"$bytesHex":…}`, so `[1][0].$bytesHex` is an ordinary path), returning `value`/`changed`; `diff` runs each variant once and gives a **dependency matrix**: `sensitive` = fields whose single-field change **does** move the observed value (part of the preimage), `insensitive` = fields that do not move when changed — multi-field variants do not participate in attribution (impossible to tell who contributed). `list`/`drop` manage templates. All are pure functions (`getPath`/`setPath`/`summarizeDiff`) with unit tests; the agent only executes. Verification: `daemon/test/oracle.test.ts` 6 cases (paths/immutable writes/matrix attribution/template not polluted/unknown id errors/target exception pass-through), **349 passed**, `tsc` 0; `tools/verify_v120_oracle_diff.sh` (device) uses sandbox static facade `JniCallStatics.staticCombine(label,count)` (returns `S:<label>:<count>`) to prove every step record→replay→diff: baseline `S:ADH:7`, `[1]=8 → S:ADH:8`, both variants enter `sensitive`, a no-change patch enters `insensitive` — PASS.

> Implementation status (v4.119, **implementation + host unit tests + physical-device gate complete**): **write watchpoint inside the hit** `native_hook { traceWatch: "x0:32" }` (same window grammar as `mem`: register + signed offset + optional one-level dereference). The reason is hard: hardware watchpoints need `perf_event_open(PERF_TYPE_BREAKPOINT)`, and the app domain is rejected on this device (**errno 13**), so "which store wrote this memory" previously **had no answer** — an instruction trace only knows what code ran, not where a write landed. Now it is a fact: during the trace, attach QBDI `qbdi_addMemRangeCB(QBDI_MEMORY_WRITE)` to `[lo,hi)`, with receipt `traceWatch {lo, hi, count, truncated, hits:[{pc, insn, addr, size, value}], error?}`; the range is computed from registers **at the hit instant** (so the caller supplies registers rather than an expiring absolute address), and **only takes effect for that run** (the per-thread VM is reused across hits, so `qbdi_deleteInstrumentation` runs right after the run, otherwise the next hit pays for the previous range). The same three guards are shared with `traceInsns`; `traceWatch` must be paired with `traceInsns` or it is rejected ("installed a hook but never observes" is the worst kind of lie). Host: `normalizeTraceWatch` (**exactly one window**, canonical, throws on invalid), default payload does not carry the key; `native_hook` status echoes `traceWatch`. Verification: `daemon/test/native_hook_trace.test.ts` adds 3 cases (no key by default / normalization with signed offset / reject multiple windows and missing traceInsns), **343 passed**, `tsc` 0; `tools/verify_v119_trace_watch.sh` (device) uses a generic fixture (reads 8 bytes and does `buf[0]^=0xff`) to assert the event has `hit.addr == buf`, `size == 1`, `value == 0xbe`, `insn` is `strb`, `lo` is the resolved range start; then re-activates the same hook **without** `traceWatch` and asserts the event has **no** such key while `trace` remains — PASS. Regression `v117/v118/v114` all green. **Supplement (same round)**: `traceWatch` also accepts an **absolute address** `0x7443113690:32` — "learn a buffer from one hit, then ask who writes it" is common, and then no register points to it; `mem`/`memAfter` still accept only registers and explicitly reject absolute addresses (the copy window must be re-read on every hit, otherwise it silently pins one hit's buffer). At the same time, the `traceInsns` cap goes 4096 → **65536** (4096 instructions are not enough to cross a parsing loop; the real guardian is the 300 ms wall clock, whichever comes first stops), synchronized in the host constant and unit tests.

> Implementation status (v4.118, **implementation + host unit tests + physical-device gate complete**): **hit-point window can read backward** `x<reg>-<off>:<len>` (`x3-40:40`). The reason is not "convenience": the template interpreter stores instruction records in **one contiguous array**, so "the instruction that produced this value" is at `pc-10`, **before the handler receives the pointer** — a look-forward-only grammar can never answer "what was the previous instruction". Implementation: the agent's `parse_window` accepts `-` (the offset of `@#<n>` is still an unsigned byte index, negative values are a separate issue and are rejected directly), computes the address as signed on hit, and reports `underflow` on borrow below 0 rather than wrapping to a huge address; canonical spelling keeps the minus sign (`x0-8:16`), echoed in status. Host: `parseMemWindows` uses the same grammar, `±65535` cap (error text writes `±`), canonical strips zeros. Verification: `daemon/test/native_hook_mem.test.ts` adds 1 case (positive and negative offsets, `-0` normalization, `@x1-8`, cap, `@#1-8` rejected) + 1 existing text update (340 passed, `tsc` 0); `tools/verify_v118_negative_window.sh` (device) writes a known 16-byte pattern then calls a **cold** fixture (`buf+8`), requiring the record to have `offset:-8`, `hex` to be exactly those 16 bytes, status to echo `x0-8:16`, and the target to survive — PASS.

> Implementation status (v4.43, **implementation + host verification complete, physical-device verification pending**): **syscall monitoring advances from "what happened" to "who issued it, how many times, and whether the hook is right"**. `syscall_digest` (MCP + `POST /api/syscall/digest`) reads the current session's `NATIVE_HOOK` events (`syscall_watch` now installs hooks with `backtrace:true`, and events carry the call chain at the hit instant), groups by **(syscall number, caller frame)** giving count/first and last time/thread, and **prefers the first frame outside libc** as the "originator" (exactly what fingerprint capture troubleshooting needs); it also compares **runtime x8 with the statically attributed number per event**, and lists mismatches as `mismatches {hookId, attributed, observed, count}` when they differ — precisely filling the gap "attribution may be wrong but nobody compares". **Argument decoding**: `syscall_args.ts` translates registers into path/struct/flags (`openat` path + flags access mode, `uname` utsname, `connect` IPv4/IPv6, `memfd_create` name, `ioctl/socket/read/write/getrandom/kill/prctl` scalars); pointers are read bounded by the Host through the agent (`decodeLimit` default 40, `decode:false` disables), unreadable writes `(unreadable)`; the digest additionally gives a **`paths` histogram** and per-group `example`. The pure function `digestSyscallSamples` has 10 unit tests and `syscall_args` has 9 (libc frame skipping, grouping/time window/thread deduplication, unknown number not lost, name table, mismatch detection, empty-input explanation, unsigned by offset, plan/path/flags/uname/dual-stack sockaddr/ioctl/unreadable/garbage string); `tools/verify_v81_syscall_digest.sh` (host) runs all **44** daemon unit tests + synthetic hit assertions + argument-decoding assertions + MCP schema, **PASS**. Physical-device verification (watch a libc.so uname site → trigger the sandbox probe → digest must give `adh_libc_uname_probe` as caller and all `observed` = 160) remains until the phone is available.

> Implementation status (v4.41, **implementation + host verification complete, physical-device verification pending**): **AI-friendly summary for trace logs**. `qbdi_trace` returns at most 8192 raw instructions at once — precise but unreadable. Added `daemon/src/trace_digest.ts` (pure function `digestTrace`): aggregates the instruction stream into **loops** (back-edge target + body size + iteration count), **call targets** (count; gives symbols when a module dump is available), **memory access shapes** (`ldr/str [base+off]` counts), **immediate constants** (auto-labels known crypto magic, e.g. TEA golden ratio, MD5/SHA1/SHA256 initial values), **branch shapes** (conditional/unconditional/indirect + target counts), **hot instructions**; and gives honest annotations (hit the 8192 cap, `blr` target unresolved, no loop means it may be straight-line code). MCP `trace_digest` (+ `POST /api/trace/digest`) completes "run trace + summarize + symbolize call sites/hot spots" in one call. **Verified**: `tools/verify_v80_trace_digest.sh` (host, 18 unit tests + synthetic trace assertions + MCP schema); **physical-device verification (run against `adh_add_target` in `libadhdetect.so` and assert the digest content) remains until the phone is free** — meanwhile the module/symbol resolution in `backtrace.ts` was extracted to `module_symbols.ts` (reused by digest), and `verify_v77/v78` need a physical-device rerun to confirm no regression.

> Implementation status (v4.48, **implementation + host verification complete, physical-device verification pending**): **native event throttling `throttleMs`** — hot sites (`read`/`write`/`futex`) can emit tens of thousands of `NATIVE_HOOK` events per second; once the event ring fills, the summary reads like "the target did nothing", so throttling solves an **honesty** problem, not traffic. Each hook has one window: at most **one event is emitted** per window, and suppressed hits **still count** — the next event carries `throttled` (how many hits this event represents), and `status` carries the cumulative `throttled`, so the identity **`hits = emitted events + throttled`** always holds. Window 0 = emit every one (default, behavior and warnings unchanged), >0 clamped to **0..60000 ms** with the effective value echoed in status; slot reuse and reactivation after soft uninstall both zero the window and counters. **Throttling only suppresses events, never changes behavior**: `argIndex` argument rewriting, `returnValue` replacement, and `skipOriginal` still take effect on hits inside the window (`record_site` still answers "do not call the original") — throttling never turns a behavior-changing hook into "sometimes passes through"; the implementation is lock-free (one relaxed timestamp read on the hit thread, window uses `CLOCK_MONOTONIC`, suppressed increment fetched with `exchange`, so two concurrent emitters never double-report the same batch of hits), and the failure mode is "emit one extra event", never blocking the target thread. On the Host side, new pure function `daemon/src/native_hook_args.ts` (`normalizeThrottleMs`: default/≤0 = 0, >60000 clamped, non-number **rejected** rather than treated as 0; `nativeHookInstallPayload` assembles uniformly); `native_hook_all` and `syscall_watch` both go through it — "throttleMs is really live" is henceforth a unit-testable fact; `native_hook` / `native_hook_all` / `syscall_watch` / `syscall_trace` (MCP + REST) all expose `throttleMs`, and REST returns **400** for invalid values (bad parameter is not a device error). Verification: `daemon/test/native_hook_throttle.test.ts` 12 unit tests (off by default/clamping/truncation/rejecting garbage values/assembly/no silent throttling, plus the **install round trip**: injected sender asserts the payloads truly emitted by the two host tools carry `throttleMs`, and mid-way failure must return already-installed hooks to the caller) + `tools/verify_v86_native_throttle.sh` (host: run unit tests + assert the agent "rewrites first then throttles, suppressed hits count and still answer skipOriginal, status carries window and cumulative" + assert host tools really carry the field + MCP four-tool schema), **PASS**; agent rebuild with zero warnings passes.

> Implementation status (v4.47, **implementation + host verification complete, physical-device verification pending**): **one-stop syscall tracing** `syscall_trace` — `start` calls `syscall_watch` and **automatically chains its response's attribution into `expected {hookId: nr}`** (misalignment surfaces as mismatch, rather than being hand-copied wrong), `digest` goes through shared `drainSession` + `syscall_digest` (caller/count/`paths` histogram/mismatch), `stop` uninstalls only the passed ids (explicitly rejects empty list and 0). Fails loud if no hook can be installed. MCP tool count → 71; 8 pure assembly unit tests + `tools/verify_v85_syscall_trace.sh` (host, PASS).

> Implementation status (v4.46, **implementation + host verification complete, physical-device verification pending**): **native batch hooking** `native_hook_all` — given `module` + `prefix/contains/exact` filters, the Host parses the module dump's export table, selects only **STT_FUNC** (can `exclude` noise), takes the first `limit` (≤16) in address order and installs inline hooks one by one, returning `hookIds` + `matched` vs `installedCount` + per-symbol failure details; `action:unhook` uninstalls only the passed ids; `confirm:true` is required. MCP tool count → 70, 7 pure-function unit tests + `tools/verify_v84_native_hook_all.sh` (host, PASS).

> Implementation status (v4.45, **implementation + host verification complete, physical-device verification pending**): **Java class-level trace summary** `java_trace` — three phases `start / digest / stop`. `start` uses v4.44 `hook_all` to hook an entire class (or all overloads of a specified method) and **keeps** the hooks; `digest` first explicitly `capture_drain`, then aggregates these hookIds' `JAVA_HOOK` events into per-method count/first and last time/thread/last arguments and return value/error count, **timeline** (keeping the latest window), and **caller histogram** (with `stack:true`, takes the innermost App frames of the Java call chain); `stop` uninstalls only the passed ids. MCP `java_trace` + `POST /api/java/trace`; 7 pure-function unit tests + `tools/verify_v83_java_trace.sh` (host, PASS).

> Implementation status (v4.44, **implementation + build complete, physical-device verification pending**): **Java-side batch hooking `action=hookAll`** (compare Frida's `overloads.forEach(hook)`). One call gathers all matching methods of the class (**declaration + inheritance chain**, optional `method` and `params` filters, `"*"` meaning any), and takes the **existing single-method install path** one by one (constructor restrictions, slot cap, partial-failure rollback, and other rules exactly the same), returning `hookIds[]` and **`matched`** (how many matched) — truncation by `limit` is visible at a glance. The dedup key is **(method name, parameter list)**: dedup by parameters alone would silently drop one of `foo(int)` and `bar(int)` (found by self-check during implementation). MCP `java_hook action:hookAll` (+ `limit`) and the same-named HTTP route parameter; agent builds with zero warnings. The physical-device verification script `tools/verify_v82_java_hook_all.sh` is written (two `ping` overloads each produce events; a class-level batch with `limit=3` must have `installed=3 < matched`; process survives `unhook 0`), waiting for the phone to be reconnected.

> Implementation status (v4.40, verified on physical device `aa165071`): **Java hook hits carry a call chain** (sibling capability of the native version, v4.39). With `java_hook stack:true`, `AdhJavaHookBridge` collects a bounded call chain in the callback (`Class#method:line`, innermost first, at most 12 frames/512 chars) and **filters out capture itself and the hook pipeline** (`java.lang.Thread`, `dalvik.system.VMStack`, `java.lang.reflect.Method`, `AdhJavaHookBridge`, LSPlant's `NativeBridge_` synthetic class), so the event's `stack` is "who called the target method"; per-hook status gives `stackCapture` and `lastStack`, and status top level carries the `stackCapture:true` capability bit. Off by default (one stack walk per hit). Physical-device verification `tools/verify_v79_java_stack.sh`: hook `HookProbe.ping(String)` (stack:true) then call via `stackOuter → stackMiddle → ping`; the event `stack` is exactly `com.adh.sandbox.HookProbe#stackMiddle:33 <- com.adh.sandbox.HookProbe#stackOuter:36` (right order, no pipeline frames), status.lastStack matches; hooking the same method again **without stack** yields an event with **no** stack field while functionality is unchanged, and the process survives after two unhooks.

> Implementation status (v4.39, verified on physical device `aa165071`): **native hook hits carry a call chain** (compare Frida `Thread.backtrace()`). Key design lesson: **the chain must be collected at the hit instant** — the first version had the Host read the target stack afterward and got memory already reused/zeroed by the process (physical-device phenomenon: `[fp]`/`[fp+8]` all 0, only `lr` trustworthy). Now `native_hook backtrace:true` makes the agent walk the x29 chain directly on the hit thread: first `pthread_attr_getstack` to get this thread's stack bounds (thread-locally cached once), then within the bounds read `[fp]`/`[fp+8]` frame by frame, up to 8 frames, written into the event's `bt` (`bt[0]` is the `x30` immediate caller). Host-side `native_backtrace` (MCP + `POST /api/native/backtrace`) locates each frame's module by **the maps region containing it** (the former min/max match misidentified sandbox frames as `base.apk`), and parses `.dynsym` via PT_DYNAMIC to give "module+offset+nearest symbol (exact when size covers it)", so it also works on **memory-reconstructed images (no section header table)**; a library mapped inside an APK is truthfully reported as `symbolSource=archive-mapped`. Honest failure surface: unmapped return address (`return-address-not-mapped`, list ends there), unreadable stack, fp not in a writable mapping, chain not increasing or cyclic — each written into `stopReason`, no fabricated frames. Physical-device verification `tools/verify_v78_hook_backtrace.sh`: `adh_bt_outer → adh_bt_mid1 → adh_bt_mid2 → adh_bt_target` (this sandbox library is built with `-fno-omit-frame-pointer`) has all three frames `exact`, frames 4/5 land in `libadh_agent.so` (caller of the native_call trampoline); then an explicit path with `fp=0x1` verifies "stops at frame 1 + explains why".

> Implementation status (v4.38, verified on physical device `aa165071`): **L1 upgraded to "attributable + filterable by name", with coverage extended from "the target's own direct svc" to libc wrappers** — an ordinary App does not issue `svc` itself; it calls bionic wrapper functions stubbed in `libc.so`. New Host-side static attribution: for each `svc #0` site, decode backward the "MOV that writes the number into x8" (MOVZ x8/w8,#imm / MOVZ x8,#imm,lsl #16), stopping at any control-flow instruction (never borrowing a neighbor stub's number); if undecodable, truthfully report `unknown`, no guessing. `syscall_watch` therefore supports `syscalls: ["uname","openat",117]` filtering (name/decimal/hex all accepted), and **fails loud** when 0 hits; `native_syscall_scan` likewise returns each site's number + name. Physical-device data: bionic `libc.so` has 224 `svc` sites, 223 attributed successfully (`openat/getrandom/uname/getuid...`, 1 undecodable); `syscall_watch module=libc.so syscalls=["uname"]` hooks only that 1 site, and after the sandbox probe calls libc `uname()` the `NATIVE_HOOK` event `x8=0xa0` hits, with the process surviving after unhook (`tools/verify_v77_syscall_watch_libc.sh`). The attribution decoder has unit tests independent of the physical device (`daemon/test/syscall_watch.test.ts`, 7 cases) — the first version caught a fatal bug: JS bitwise AND is a **signed int32**, so `0xd2800008 & mask` falls in the negative domain and the positive literal never holds, leaving attribution **all empty** while all static checks were green.

---

## 9. F — File and System API Monitoring

This section is an independent view of **Java-layer** file/system monitoring (working with D.7.3 and D.7.4), focused on Web UI display.

### 9.1 Event Record Format

```text
FileEvent {
  event_type: READ | WRITE | DELETE | RENAME | MKDIR | ...
  timestamp, thread_id
  path, fd
  size, data_preview
  source: JAVA | LIBC | SYSCALL
  stacktrace
  class_name, method_name  (if from Java)
}
```

### 9.2 Noise Filtering

Inheriting the iOS noise-filtering approach:

- System path whitelist/blacklist
- Automatic noise reduction for high-frequency useless paths
- "Show noise" mode: display filtered events
- Users can mark "not noise" as feedback to rules

### 9.3 File Browsing (optional advanced)

- List directories accessible to the App (data/data/package name/...)
- Read / download files inside the sandbox (requires permission declaration and secondary confirmation)
- Linked with file events: click a path to view related events

---

## 10. G — Network Monitoring

**Function**: capture network requests and responses, and correlate them with crypto events.

### 10.1 Java-Layer Network

| Framework | Monitoring method |
|------|----------|
| `HttpURLConnection` | hook input/output streams |
| `OkHttp` | hook `RealCall.execute/enqueue`, `Request/Response` |
| `Retrofit` | hook ServiceMethod layer |
| `WebView` | hook `loadUrl`, `shouldInterceptRequest` |
| `SSLSocket` | handshake and read/write |
| `HttpsURLConnection` | same as HttpURLConnection |

**Recorded content**:

- URL, method, request headers, request body
- response status, response headers, response body
- elapsed time, thread, call stack
- requests and responses **paired** into one record (inheriting the iOS pairing approach)

### 10.2 Native-Layer Network

| Function | Recorded content |
|------|----------|
| `SSL_write` / `SSL_read` | plaintext data (when the App brings its own TLS stack) |
| `connect` | destination address |
| Cronet / in-house protocol | custom hook per module |

**Boundary**: if system TLS does not go through App import slots, it may not hit; the UI must state this.

### 10.3 Correlation Analysis

**Function** (inheriting iOS `correlate_request`):

- Given a network event, find related crypto events in the time window + thread dimension
- Output: which Cipher/MessageDigest/Mac calls happened before/after that request
- Visualization: overlay of network requests and crypto calls on a timeline

---

## 11. H — Crypto Algorithm Observation and Analysis

### 11.1 Dynamic Channel (mainstay)

Aggregates hook output from D.7.2 and E.8.4 into a unified "algorithm observation console":

- Real-time event stream
- By algorithm category: Digest / HMAC / Symmetric / Asymmetric / Base64
- By operation category: Init / Update / Final / Encrypt / Decrypt / Sign / Verify
- Details: Key / IV / plaintext / ciphertext / Hex / HexDump / call stack
- Streaming reassembly: multiple updates merged into complete input/output

### 11.2 Static Channel

**DEX scan** (performed in adhd on indexed dex):

- Methods referencing `javax.crypto.Cipher`, `java.security.MessageDigest`, and similar classes
- Algorithm name strings in `const-string` (AES, RSA, MD5, HmacSHA256, etc.)
- `invoke` chain: call path from entry method to crypto API

**Native scan** (on dumped so):

- Imported symbols: EVP_*, AES_*, MD5_*, SHA*_*
- Strings: algorithm names, key-related constants
- Output a list of "suspected algorithm functions"

### 11.3 Static + Dynamic Combination

```text
Statically locate suspected sign() method
    ↓
Dynamically hook that method + Cipher.init
    ↓
After one login flow, output the complete algorithm chain
    ↓
Click to jump to smali / native disasm
```

### 11.4 Stripped Native Crypto Constant Signature Scan

Gray-market apps often put crypto in native code, statically linked + symbols stripped, so `EVP_*`/`AES_*` symbol hooks miss. Scan dumped so files for **algorithm characteristic constants** to locate suspected algorithm functions, then inline hook at fixed points:

| Characteristic constant | Recognized object |
|----------|----------|
| AES S-box / inverse S-box, Rcon | AES |
| `0x6a09e667…` (8 initial values) | SHA-256 |
| MD5 init `0x67452301…`, T table | MD5 |
| SHA-1 init `0x67452301…0xC3D2E1F0` | SHA-1 |
| Base64 alphabet `ABC…/+` | Base64 |
| TEA/XTEA delta `0x9E3779B9` | TEA family |
| CRC32 polynomial table | CRC |

**Output**: list of suspected algorithm function candidates (module + offset + matched constant), one-click inline hook.

### 11.5 String Decryption Routine Observation

Obfuscators encrypt constant strings and decrypt them at runtime. Capabilities:

- Identify/hook string decryption functions (Java static methods or native), recording input ciphertext → output plaintext.
- Or dump memory after decryption to reconstruct the **plaintext string table**.
- Linked with the dex index: backfill decrypted plaintext into method context to cancel string obfuscation.

---

## 12. I — Trace Engine

**Function**: observe real execution paths. Three kinds; do not mix them.

### 12.1 Java Method-Level Trace (mainline)

**Records**:

- method entry / exit
- arguments / return value / exceptions
- thread, call stack, elapsed time

**Filtering** (must be supported, filtering enabled by default):

- By package name / class name / method name
- By keyword hit
- By API type: crypto / network / file / device info
- By thread
- By time window (trace only N seconds)
- By hit count cap

**Output**:

- Call tree
- Thread timeline
- Jump to compare with smali

### 12.2 DEX Instruction-Level Trace (debug mode)

**Boundary**: ART may JIT/AOT and does not necessarily execute dex opcodes one by one.

**Positioning**: small scope, specified methods, debug mode.

**Capabilities**:

- Opcode-level execution record for a specified method_idx
- Force interpreted execution / instrumentation when necessary
- Compare with smali line numbers

**Forbidden as a default feature**: no whole-process DEX instruction trace.

### 12.3 Native Trace (QBDI)

**Filter dimensions**:

```text
scope: module | address range | function | thread | duration | hit count | condition
event: call | ret | basic block | instruction | mem read | mem write | register snapshot
```

**Modes**:

| Mode | Purpose |
|------|------|
| Function-level trace | default, see call relationships |
| Basic-block trace | branch analysis |
| Instruction-level trace | algorithm reverse engineering, specified address range |

**Output — TraceEvent**:

```text
timestamp, pid, tid, module, pc, symbol, event_type
asm, regs, mem_access, call_depth, correlation_id
```

**Web UI**:

- Function call tree
- Thread timeline
- Basic-block graph
- Instruction list + disassembly
- Register changes
- Memory read/write hot spots

---

## 13. J — Disassembly and Binary Analysis

**Function**: based on Capstone, main analysis happens in adhd; the Agent only provides lightweight on-the-fly disassembly.

### 13.1 Address Model

```text
Runtime Address = module_base + offset
File Offset     = ELF segment mapping
Display         = libcrypto.so + 0x345678
```

The Web UI prefers showing `module + offset` or `symbol + offset`, not just a bare absolute address.

### 13.2 Disassembly Capabilities

- Disassemble N instructions by address
- Disassemble by byte hex
- Disassemble by function range (known start/end address)
- Enumerate executable segments per module and disassemble
- Architectures: ARM32 / ARM64 (mainline), extensible to x86

### 13.3 Binary Analysis

```text
BinaryAnalyzer
├── module list
├── executable segment enumeration
├── symbol table / dynamic symbols
├── imports / exports
├── strings extraction
├── function candidates (entry / prologue recognition)
├── branch targets / call targets
├── xref (who calls whom)
└── search index
```

### 13.4 Search Capabilities

- String search
- Symbol name search
- Address search
- Assembly mnemonic search
- Immediate search
- call / jump target search
- Function cross-reference

### 13.5 Integration with Trace

- Trace hit PC → one-click disassemble that address
- Disassembled call instruction → jump to target function
- Function-level trace tree node → expand into instruction list

---

## 14. K — Dex Indexing, Search, and Disassembly

**Function**: on-demand decompilation, not full jadx.

### 14.1 Dex Parsing

Parse the standard dex structure:

```text
string_ids / type_ids / proto_ids / field_ids / method_ids / class_defs / code_item
```

Supports: standard dex, multi-dex, repaired in-memory dex.

### 14.2 Indexing

| Index | Content |
|------|------|
| string index | all strings |
| class index | class name, superclass, interfaces, access flags |
| method index | class name, method name, descriptor, access |
| field index | class name, field name, type |
| invoke xref | method → callers / callees |
| string xref | string → used_by_methods |
| field xref | field → readers / writers |

### 14.3 Search (higher priority than full decompilation)

| Search type | DEX instruction feature |
|----------|-------------|
| String | `const-string`, `const-string-jumbo` |
| API call | `invoke-virtual/static/direct/interface` |
| Field | `iget/iput/sget/sput` |
| Class reference | `new-instance`, `check-cast`, `instance-of`, `const-class` |
| Crypto feature | Cipher, MessageDigest, Mac, SecretKeySpec, Base64 |
| Network feature | OkHttp, Retrofit, WebView, HttpURLConnection |

**Typical workflow**:

```text
Search "/api/login"
  → which methods use this string
  → whom these methods call / who calls them
  → one-click view smali
  → one-click generate Hook template
  → one-click start crypto trace
```

### 14.4 Disassembly Output

- **smali**: `dex_sha256 + method_idx → smali` (generated on demand, cached)
- **Pseudo-Java**: generated on demand at method level, not full decompile
- **CFG**: basic blocks + branch visualization (advanced)

### 14.5 Caching Strategy

```text
dex_sha256 + method_idx  -> smali
dex_sha256 + method_idx  -> pseudo_java
dex_sha256 + string_idx  -> used_by_methods[]
dex_sha256 + method_idx  -> callers[] / callees[]
```

Do not cache full decompilation results, to avoid memory explosion.

---

## 15. L — Unpacking Assistance

**Positioning**: runtime dex capture / dump / repair assistance, not a "universal unpacker".

### 15.1 First-Generation Whole-App Hardening

The shell decrypts the real dex and loads it.

**Tool capabilities**:

- hook `DexClassLoader` path → copy dex
- maps scan for dex magic → dump
- classloader monitoring → automatic capture
- dex header repair
- automatic indexing

### 15.2 Second-Generation Extraction Shells

Method bodies are decrypted only at runtime.

**Tool capabilities**:

- dump after class loading
- dump after a method first executes
- compare `code_item` before and after execution
- targeted dump for a specified class/method
- validity check: which methods are recovered, which are still empty

### 15.3 In-Memory Dex Type

`InMemoryDexClassLoader` + `ByteBuffer`.

**Tool capabilities**:

- hook constructor → dump full ByteBuffer content
- repair header → index → search

### 15.4 VMP Virtualization Shells

**Tool capabilities** (assistance; no promise to restore Java):

- trace VM dispatch
- identify opcode handlers
- dump vm bytecode
- record inputs and outputs
- locate key API calls

### 15.5 Product Description Boundary

```text
Supported: runtime dex capture, in-memory dex dump, method body recovery assistance, extraction-shell analysis assistance
Not promised: restoring every shell into readable Java source, complete VMP semantic recovery
```

**Wording (confirmed 2026-10-01)**: **every scenario type has corresponding tools and processes; not every shell is guaranteed 100% recovery;
recovery rate is reported truthfully** (numerator/denominator both come from real parsing; unsolvable ones are explicitly `unresolvable` and counted in the denominator).
That is: the product promises "a set of methods and verifiable progress that can be used to work on any class of shell",
not "any shell can produce readable source code". **Shell types without real samples do not enter the schedule** (see §22.3).

### 15.6 ART Structure-Level Dex Capture (mainstay, high priority)

Does not depend on dex magic, disk paths, or ClassLoader constructor arguments; directly associates the real DexFile from ART runtime structures. Obfuscation/hardening cannot change already-loaded bytecode, so this is the most robust capture path.

**Capabilities**:

- Traverse `ClassLinker` / `DexCache` / `ClassLoader` to enumerate loaded Class ↔ DexFile relations
- Record the mapping: `ClassLoader → DexFile → begin/size`
- Dump from the ART DexFile memory address (supports CompactDex → expanding to standard dex)
- **Cross-check** with maps magic scan results
- Maintain resolvers per Android API level (ART internal structures change across versions; **prioritize covering test device SDK 36**)
- On failure, output a **structure probe report**; do not fail silently

**Output**: `DexIdentity.source = ART_DEXFILE`, `art_location`, `class_loader_id`, `begin`, `size`, `api_level`

### 15.7 Method Body Recovery Assistance

For second-generation extraction shells (method bodies decrypted only at runtime). Two modes, **no indiscriminate bulk active invoke** (to avoid triggering risk control/network/data deletion/self-destruction):

**Mode 1 · Passive recovery**:

- Compare `code_item` before and after the method really executes
- Automatically snapshot code_item on hook/trace hit
- Mark each method's body recovery state (recovered / still empty / not triggered)

**Mode 2 · Controlled triggering**:

- Enabled only for the sandbox or methods the user **explicitly selects**
- Skipped by default: constructors, native methods, synchronized methods, methods whose call chain contains dangerous APIs
- Supports dry-run risk analysis, one-shot, timeout, thread isolation, exception capture
- Record `code_item` differences before and after triggering

**Boundary**: no promise of no side effects; no default bulk invoke; do not automatically execute unknown business methods.

---

## 16. M — Event Center and Correlation Analysis

**Function**: data produced by all modules enters the event center uniformly.

### 16.1 Event Types

> **Current status (2026-11-29 annotation)**: The implementation has **4 capture categories** — `crypto` / `net` / `file` / `system`
> (`Capture.category` in `daemon/src/host_types.ts`). JAVA_HOOK/JNI/NATIVE hits are folded into these four categories by the `func` field;
> DETECTION is not an event type but analysis derived afterward from the capture stream (`detect_summary`); AUDIT has no separate category ring,
> only the Host-side `events.jsonl`. The 12-category bus below is an **unimplemented specification target**.

```text
(target, unimplemented)
CRYPTO      — crypto API call
FILE        — file read/write
NETWORK     — network request/response
SYSTEM      — dlopen/dlsym/mmap etc.
JAVA_HOOK   — custom Java hook hit
JNI         — JNI call
NATIVE      — native hook hit
DEX         — dex load/capture
DUMP        — dump completed
TRACE       — trace event
CLASS_LOAD  — class load
DETECTION   — target's anti-analysis detection (debug/root/signature/emulator/integrity)
AUDIT       — tool self-audit (hook install/RPC/errors, independent of target event stream)
```

### 16.2 Event Record Format

```text
Event {
  seq: u64                    — globally increasing sequence number
  type, category, timestamp_ns
  pid, tid
  source: JAVA | LIBC | SYSCALL | DBI
  summary: string             — for list display
  detail: object              — complete data for the detail page
  stacktrace: string[]
  correlation_id: optional     — correlation group
  related_dex: optional
  related_method: optional
  noise: bool                  — whether filtered as noise
}
```

### 16.3 Event Browsing

- Real-time event stream (WebSocket push)
- Filter by type / time / keyword / size
- Pause / resume capture
- Clear (memory + optional files)
- Expand single record detail
- Batch export

### 16.4 Correlation Analysis

- Network request ↔ crypto call (time window + thread)
- dex load ↔ class load ↔ method hook hit
- native dlopen ↔ symbol call ↔ crypto
- User-defined: event B within N seconds after event A

---

## 17. N — Web Observation Console

**Function**: a browser-accessed real-time console, not a simple file download page.

### 17.1 Page Structure

| Page | Function |
|------|------|
| **Dashboard** | Current session, process info, dex/so/hook/trace/dump counts, health status |
| **Dex Browser** | dex list, class/method/string/API search, xref, smali/pseudo-Java |
| **Native Browser** | module list, symbols, imports/exports, strings, disasm, xref |
| **Hook Center** | install/manage Java/native hooks, template library, custom rules |
| **Crypto Lab** | algorithm observation console, Algorithm Session details, static scan reports |
| **Network** | request/response list, details, correlation with crypto |
| **File Monitor** | file event stream, path search, noise mode |
| **Trace Viewer** | call tree, timeline, instruction list, registers, filter configuration |
| **Dump Center** | dump tasks, artifact list, download, index status |
| **Memory Explorer** | maps browsing, region reading, magic scan, dump |
| **Object Inspector** | live instance enumeration, field reading, in-heap String/byte[] search, low-risk getter calls (module T) |
| **Anti-Analysis Radar** | target's debug/root/signature/emulator/integrity detection events, detection-method list, behavior-branch annotation (module V) |
| **Injection Center** | injection backend selection, Zygisk/Gadget/simulated injection, agent load status (module W) |
| **Compatibility & Health** | interference-resistance diagnostic reports, hook backend availability, self-audit logs, diagnostic bundle export (modules S + P) |
| **MCP Center** | tool list, schema, call history, token management |
| **Settings** | access control, filter rules, export, diagnostics |

### 17.2 Common UI Capabilities

- Multi-tab architecture
- Left/right split master-detail (list + detail)
- Live refresh + "N new events" hint
- Keyword search, category filter, size filter
- Details: Hex / HexDump / call stack / related jumps
- Pause / clear / export
- Process info bar: package name, PID, UID, Android version, device model, memory
- Health status banner (red = hook failure or service abnormality)
- Offline/disconnected hint

### 17.3 In-Process Overlay (optional)

Inheriting the iOS floating-window idea, optional on Android:

- System overlay floating window / persistent notification bar
- Show per-category event counts
- Show adhd connection status and service address
- Click to jump to Web or expand a simplified log

### 17.4 Diagnostics and Feedback

Inheriting the iOS "audit log" idea:

- One-click diagnostic report: version, target App, hook health, event statistics
- Copy / export report
- Default report contains no business-sensitive data (key/plaintext)
- Optionally attach a summary of the most recent N non-sensitive events

---

## 18. O — MCP Server

**Function**: lets AI clients (Cursor, Claude, etc.) programmatically operate the workbench.
**Deployment location**: only in `adhd`, not in the target process.

### 18.1 Transport (rewritten per code, 2026-11-29)

Current status:

- **POST-only JSON-RPC** (`daemon/src/mcp.ts` + `POST /mcp`), no GET, no SSE streaming.
- Read operations need no authentication; operator write operations require `x-adh-operator-key` (no generic token gate).
- **AI clients do not connect directly to HTTP `/mcp`**: access goes through the published `adh` CLI's stdio gateway (`adh connect` → `adh mcp`).
- Measured 95 tools (2026-11-29); naming is snake_case whole words (`memory_maps`/`process_list`),
  not the dotted style in §18.2 below (`memory.maps`) — the §18.2 list is outdated as a whole; the live list is generated in real time by `/api/mcp/doc`.

Target (unimplemented): MCP Streamable HTTP (POST/GET + SSE streaming); shared Service Layer with the HTTP API; Token authentication.

### 18.2 Tool List

**Process management**:

```text
process.list / attach / detach / info
```

**Memory**:

```text
memory.maps / read / search / dump / scan_magic
```

**Dex**:

```text
dex.list / dump / search_string / search_method / search_api
dex.disassemble_method / xref / class_info
```

**Java Hook**:

```text
java.hook / unhook / list_hooks
java.trace_method / crypto_watch
```

**Native**:

```text
native.modules / symbols / disasm / disasm_function
native.trace_function / trace_range / trace_stop
```

**Files and system**:

```text
file.watch_enable / events
syscall.watch_enable / events
```

**Dump**:

```text
dump.list / download / status
```

**Trace**:

```text
trace.start / stop / query / export
```

**Events**:

```text
events.query / get / correlate
stats.get / health.get
```

**Disassembly**:

```text
disassemble.bytes / address / function
binary.search_string / search_symbol / imports / exports
```

**Live object introspection (T)**:

```text
object.find_instances / read_fields / search_heap / invoke_getter / get
```

**Anti-analysis behavior observation (V)**:

```text
detect.watch_enable / events / summary
```

**Interference resistance and injection (S / W)**:

```text
compat.probe / report
inject.backends / attach_zygisk / pack_gadget / status
```

> Implementation status (v4.49, **implementation + host verification complete, physical-device verification pending**): **"MCP is fully operable" changed from a slogan into a machine-checkable invariant**. Previously nobody checked whether "MCP can do everything the agent can do"; an audit (40 agent command branches × reachability from the MCP import graph) caught two real classes of problems: `ping` had been **dead code** since v0.2 (implemented in the agent, never sent by the Host, so probing agent liveness could only wait for a real command to time out); and three capabilities were reachable only by REST/acceptance scripts — device file browsing (`list_dir`/`read_file`), hook engine self-test (`gothook_selftest`), channel integrity self-test (`frame_echo`). This round turned them into tools: `agent_ping` (5s liveness + round-trip latency), `engine_selftest` (`ok` = **verdict**: GOT hook must be `fired` and RELRO page protection must be `protRestored`, otherwise reports "this build can be detected"), `protocol_selftest` (oversized frame + tail marker past the old 8192 limit), `fs_list` / `fs_read` (device filesystem, 1MB cap, truthful `truncated`, binary/oversized files use `textOmitted` to explain why, base64 requires explicit enable). Implementation written once: `daemon/src/agent_probe.ts` and `daemon/src/fs_browse.ts` serve both MCP and REST (`/api/agent/ping` added; `/api/hook/selftest` status code follows the verdict; `/api/fs/*` keeps the `text` and `ok:false` that v25 depends on). The invariant is machine-checked by `tools/verify_v87_mcp_operability.sh`: **every agent op must be reachable from the MCP import graph unless `INTERNAL_OPS` states a reason** (currently the 3 remaining are used only by acceptance scripts: `crypto_probe`/`jni_probe`/`inline_crypto_test`; **2026-10-01 update: these three commands together with `capture_start`/`capture_stop` were re-arranged — the former were deleted, the latter made into formal MCP tools, and `INTERNAL_OPS` now contains only `capture_drain`**), while also reverse-checking "daemon sends an op the agent does not recognize" and the five tools' schemas. 16 unit tests (latency/clock injection, three engine verdicts + command failure not falsely blaming the engine, tail loss/truncation/padLen echo, kb clamping, empty path not sent, binary/oversized omission, bad base64 rejection) + full host gate 28 PASS / 0 FAIL / 75 SKIP.

### 18.3 Comparison with the iOS Reference Project MCP

iOS already has: disassemble, analyze_function, list_imports, get_macho_info, query_events, correlate_request, get_event, get_stats, get_diag, dump_status, etc.

Android adds on top: the full dex operation set, Java hook, native trace, memory maps, classloader information, etc.

---

## 19. P — Self-Observation and Audit Log

**Function**: fail-loud, failures must be visible (inheriting the iOS approach); the tool can self-maintain over the long term, be reproducible, and give feedback.

### 19.0 Two Independent Event Streams (key)

- **Target event stream**: captured behavior of the target App (crypto/network/file/dex/detection…).
- **Tool self-audit stream (AUDIT)**: what the Agent/adhd itself did. Two ring buffers, two views, never drowning each other.

**Self-audit content**: each hook install success/failure/skip (reason, forming a hook ledger), each dump trigger source and result, each RPC, each Agent↔adhd reconnect, ring buffer overflow, streaming crypto context loss, abnormal trace exit.

**One-click diagnostic bundle**: version + target App fingerprint + hook health ledger + most recent N self-audit entries (redacted by default, no key/plaintext), for maintenance, postmortem, issue reproduction.

### 19.1 Monitored Items

- Each hook module install result: success / failure / skip (and reason)
- Agent ↔ adhd connection state
- ring buffer overflow count
- event disk-write failure
- abnormal trace task exit
- adhd HTTP/MCP service state
- streaming crypto context loss (update without matching init)

### 19.2 Display Locations

- Web Dashboard health banner
- In-process overlay (if enabled)
- Agent log `[ADH/ERR]`
- `GET /api/health` / MCP `health.get`

### 19.3 Behavioral Principles

- Failures visible, but **never crash the host App**
- Deprecated/unavailable hook targets (e.g. removed APIs) marked separately, not drowning real alarms
- Recursion protection: do not trigger same-class hooks inside hook callbacks

---

## 20. Q — Security and Access Control

**Function**: the tool can dump memory, read files, and hook arbitrary APIs; it must prevent unauthorized access.

### 20.1 Network Listening (rewritten per code, 2026-11-29)

Current status:

- Host ADH Daemon HTTP+WS `8088` binds `0.0.0.0` (`daemon/src/index.ts`): reads need no authentication,
  operator writes require `x-adh-operator-key`. The LAN exposure surface is readable within this subnet — this is the current state, not a recommendation;
  tightening the default to loopback is a product decision.
- **The agent command port TCP `8761` no longer exists** (2026-11-28 current-only): the agent only listens on a local abstract UDS,
  reachable only by a root broker peer authenticated by the kernel; remote access must go through the authenticated Device channel (USB or explicitly authorized LAN TLS,
  durable grant checked on every dispatch). The former "trust model to be decided" paragraph is void with the port removal.
- MCP is not exposed directly to AI clients over HTTP; access goes through the stdio gateway (`adh mcp`).

Target (unimplemented): listen on `127.0.0.1` only by default; user manually enables LAN access; a token must be set after enabling LAN;
optional one-time access code, IP allowlist.

### 20.2 Dangerous Operations

The following operations require secondary confirmation:

- dump whole-process memory
- enable instruction-level trace
- read another App's data directory
- export event logs containing keys/plaintext
- disable access authentication

### 20.3 Sensitive Data

- When event details contain key/plaintext, the Web UI masks them by default and shows them on click
- Export offers an optional redacted mode
- MCP does not return full plaintext by default; an explicit parameter is required

---

## 21. R — Data Storage and Export

### 21.1 Storage (adhd)

| Data | Storage method |
|------|----------|
| Event stream | SQLite + rolling file archive |
| dex artifacts | filesystem + sha256 index |
| so artifacts | filesystem + module index |
| Index | SQLite / RocksDB |
| smali/pseudo-Java cache | files + LRU |
| Capstone disassembly cache | files + LRU |
| trace data | segmented files + index |
| session metadata | SQLite |

### 21.2 Agent Memory Policy

- ring buffer retains the most recent N events
- per-record blob cap (e.g. 64KB) to prevent OOM
- large payloads go directly to adhd via a shared-memory fd, not accumulated in the Agent
- **Hook slots expressed as product semantics (2026-10-01)**: at most **16 concurrent hooks** per target (Java / native counted independently).
  This is **product semantics, not a bare number**: exceeding it **fail-loud** rejects installation with a specific reason (`too many native hooks (max 16)`),
  **no silent queueing, no silently dropping old hooks**. Current occupancy is given by `native_hook action:status` (`slots.max/used/active/free/byMode`
  + each hook's `id`/module/symbol); to free a slot, pick one from this list and `unhook` —
  **the agent currently does not proactively "suggest which one to uninstall"**; what it provides is this directly executable list.
  `native_hook_all` batch installation truncates to remaining slots and reports `limitReason`/`effectiveLimit`/`slotLimited`;
  with 0 free slots the whole batch fails rather than failing one by one.

### 21.3 Export

- Event logs: JSON / JSONL / CSV
- Audit/diagnostic reports: text / JSON
- dump artifacts: single file / zip batch
- trace: JSON / custom format
- dex index: exportable as a standalone database

---

## 22. Sandbox Test App Requirements

**Function**: not Hello World, but a deterministic test host covering all modules.

### 22.1 Activity Breakdown

| Activity | Covered modules |
|----------|----------|
| `JavaCryptoActivity` | MD5, SHA-256, HMAC-SHA256, AES/CBC, AES/GCM, RSA sign/verify |
| `FileIOActivity` | FileInputStream, FileOutputStream, RandomAccessFile, SharedPreferences, SQLite |
| `DynamicDexActivity` | DexClassLoader, PathClassLoader, InMemoryDexClassLoader |
| `NativeActivity` | dlopen, dlsym, native AES mock, native file R/W, call chain |
| `NetworkActivity` | HttpURLConnection, OkHttp, HTTPS requests |
| `DeviceInfoActivity` | TelephonyManager, Settings, Build field reads |
| `AntiDumpMockActivity` | mmap dex-like buffer, fake header, runtime restore mock |
| `TraceActivity` | hot loop, branch, nested calls, memory R/W |
| `AntiDebugMockActivity` | ptrace self-attach, /proc/self/status TracerPid, maps self-scan, hook prologue check — verify module S survival + module V observation |
| `PackerMockActivity` | first/second-generation extraction shells, InMemoryDex, string decryption — verify L.6/L.7 |
| `NativeCryptoStrippedActivity` | stripped-symbol native AES — verify H.4 constant scan + inline hook |
| `ObfuscatedFlowActivity` | obfuscation + encryption + network full chain — end-to-end verification of H+G+M |
| `HeapObjectActivity` | live objects with known field values — verify T instance enumeration and field reading |
| `DetectionActivity` | explicitly run root/signature/emulator/integrity detection — verify V detection list hits |

### 22.2 Automated Triggering

- ADB intent triggers the specified operation in each Activity
- Each operation has an **expected output** (e.g. AES key, ciphertext hash)
- CI device tests can automatically assert hook hits and data correctness

### 22.3 Verification Criteria

```text
Each hook template        → hit can be automatically verified
Each dump type            → hash can be cross-checked
Each trace mode           → call tree can be replayed
Each search type          → known sample can be hit
Each MCP tool             → has a corresponding test case
```

**Three wordings (effective 2026-10-01)**:

- **SKIP semantic layering**: missing **optional dependency** (QBDI library present but VM cannot start, Gadget asset not fetched, gradle/toolchain not found by grep)
  = `SKIP:optional-dependency`; missing **product path** (agent cannot connect, capability cannot install, assertion does not hold) = `FAIL`.
  The criterion is "would it necessarily pass on another machine/environment that meets the bar" — if yes, it is a missing prerequisite; if no, it is a product problem.
  Reason: QBDI failing to start on the local ROM was once counted as red, reading like the product was broken.
- **Verification must state clearly "what is scanned"**: any scan-type assertion must state its scope (which mapping range, which module, which tag).
  Sandbox fixtures carry their own log tag and module name; scanning "the whole process" inevitably counts the fixture's own traces in the result — v88 narrowed it to
  the agent's own `r--p`/`r-xp` segments, and similar assertions follow suit.
- **Features without samples do not enter the schedule**: capabilities that must be premised on real samples, such as cdex/041, are not proposed, scheduled,
  or "proven" implemented with synthetic samples when there is no sample (2026-10-01 decision).

---

## 23. Overall Capability Boundary Table

### 23.1 Can Reliably Do

- Enumerate `/proc/self/maps`
- dex / so / memory dump
- runtime observation of crypto APIs (Java + OpenSSL)
- file read/write observation (Java + libc, with source labels)
- network request/response capture (mainstream frameworks)
- specified-range native trace (QBDI)
- Capstone disassembly and binary search
- dex indexing, string/API search, smali, xref
- Web + MCP remote control
- runtime dex capture and unpacking assistance
- ART structure-level dex capture (independent of magic/path)
- live Java object enumeration and field reading (module T)
- observation of target anti-analysis detection (debug/root/signature/emulator, module V)
- Zygisk + Gadget + simulated injection (module W)
- plaintext-boundary crypto observation (bypassing encryption and pinning)

### 23.2 Cannot Promise 100%

- restoring all hardened shells into Java source
- hooking all native functions (direct syscall, static linking, inline wrappers)
- whole-process instruction trace without performance impact
- all function boundaries in stripped so accurate
- VMP shell semantic recovery
- ART internal structures consistent across all Android versions
- all HTTPS plaintext (system TLS stack may not hit)
- function pointers the target cached before Agent injection

- injection survival against all commercial hardening (S is best-effort: diagnose first, then resilience; no bet on winning every time)

### 23.3 Recommended Product Description

```text
General-purpose Android runtime reverse-analysis tool: runtime observation, on-demand trace,
dex/so/memory dump, ART structure-level unpacking assistance, live object introspection,
plaintext-boundary crypto observation, anti-analysis behavior observation, Java/native analysis workflows;
Zygisk / Gadget multiple injection paths.
```

---

## 24. Restatement of Feature Principles

```text
On-demand decompilation  →  understand the code (look at what you search for)
trace                    →  see real execution (observe after filtering)
dump                     →  get real runtime content
unpacking assistance     →  turn hidden code into indexable dex
correlation analysis     →  string network/crypto/loading into a chain
```

```text
libadh_agent.so  →  capture and execute, as light as possible
adhd             →  analysis and services, as strong as possible
Web UI           →  observation and interaction, visible in real time
MCP              →  AI-programmable control, same source as HTTP
```

---

## 25. Reference Project Quick Reference

| Project | Address | Relationship |
|------|------|------|
| ios-decrypt-helper | https://github.com/taisuii/ios-decrypt-helper | Reference for product form and engineering approach; Android version fully extended |
| Capstone | https://github.com/capstone-engine/capstone | Disassembly engine |
| QBDI | https://github.com/QBDI/QBDI | Native DBI trace |
| MCP | https://modelcontextprotocol.io | AI control protocol |
| Frida Gadget | https://frida.re | Non-root injection of so |
| Zygisk (Magisk) | https://github.com/topjohnwu/Magisk | root early-inject backend |

---

## 26. S — Target Compatibility and Interference-Resistant Capture

**Goal**: in authorized forensic environments, improve the Agent's **survival capability, capture stability, and fault localization capability** under active anti-debug/anti-injection runtimes.

> Implementation status (v4.56, **implementation + host verification complete, physical-device verification pending**): **field events attributable + JNIEnv field digest**. v4.55 access events had only `field=0x..`, unable to read the field name; now `GetFieldID`/`GetStaticFieldID` events carry the id they handed out (`Class#name:sig -> 0x..`), and the new `jniFieldDigest` (MCP `jni_field_digest` + `POST /api/jni/field_digest`) uses the id→name table to aggregate accesses by (accessor, field) into "which field was read/written how many times, what the last value was, which threads"; unresolved ids keep the raw pointer and are counted separately (no guessing), and an empty window explicitly says field slots must be hooked first; drain goes through the shared `drainSession`.

> Implementation status (v4.70, **implementation + host verification complete, physical-device verification pending**): **the full JNIEnv array-region read/write family enters the table**. `Get<Type>ArrayRegion` (Java array → native buffer) and `Set<Type>ArrayRegion` (native → Java array) are bulk data channels that unpacking/verification/protocol parsing all pass through, and write-back events are direct evidence that "the target changed array content". Added 14 slots (one pair each for `Boolean/Char/Short/Int/Long/Float/Double`; the ABI has no `SetObjectArrayRegion`, and the `Byte` pair was already covered in v4.19), events are unified as `array=0x.. start=N len=N first=[…]` (bounded preview of at most 4 elements). On failure, do not trust the data: if an exception is still pending after the call, **do not read the buffer**, the event writes `<call failed>` and `ok=false`. Signatures are pinned at compile time by 14 `_Static_assert`s (the `const <T> *` formal parameter of `Set*` is thus exposed), and indices 199–214 are machine-checked against NDK `jni.h` by `tools/verify_v90_jni_table_abi.sh`; the script's coverage wording is also completed to "59 fixed + 36 field accessors + 21 families ×3 = 158 table entries", consistent with the spec index count, coverage **158/229 = 69%**, gate floor 158 (only increases). The same mechanism added exception flow + `GetJavaVM`, reference lifecycle, type introspection/monitor/weak reference/`GetVersion` in v4.67–v4.69 (coverage 115 → 125 → 133 → 144 → 158).

> Implementation status (v4.71, **implementation + host build passed, physical-device verification pending**): the array-region family's **device evidence path** (the same rule as v4.63→v4.64). The sandbox native fixture `Detection.jniArrayRegionProbe` makes each of the seven types "write-back then read" a fixed content round trip, returning `0xAD707F` only if all round trips succeed; section `(3g)` of `tools/verify_v91_jni_env_fields.sh` installs the 14 table entries one by one, triggers the fixture, requires each entry's own event to have `start=0 len=4 first=[…]` exactly matching the fixture content (both Get and Set sides), then uninstalls one by one; the `pass` expression includes `arrayProbeOk`. The fixture and declarations have passed host build (`build_detect.sh` + `:app:assembleDebug`; `.so` exported symbols and `Detection.class` declarations both checked), so running v91 on the physical device yields evidence.

> Implementation status (v4.72, **implementation + host verification complete, physical-device verification pending**): **JNIEnv array-element family (pointer-style pin/write-back) enters the table**. `Get<Type>ArrayElements` hands an element pointer (real pointer or copy, indicated by `isCopy`) to native code; `Release<Type>ArrayElements` is where writes land, and `mode` decides the landing method (0 copyback / 1 commit / 2 abort). Added 14 slots (one pair each for `Boolean/Char/Short/Int/Long/Float/Double`; the `Byte` pair already existed in v4.19), events `array=.. len=.. elements=.. isCopy=.. first=[…]`, Release events additionally carry `mode=<n>(copyback|commit|abort)`. Two hard constraints: length is obtained only with `GetArrayLength` and **only when no exception is pending** (calling JNI with a pending exception is illegal and CheckJNI aborts), preview is truncated to 4 elements by the retrieved length; Release preview is read **before** calling the original function, so the `abort` event shows exactly the discarded values. The `Byte` pair keeps v4.19's `hex=` text (pinned by v59/v63 device assertions), new types use `first=[…]`, the difference is intentional. Signatures pinned by 14 `_Static_assert`s, indices 183–198 machine-checked by v90, coverage **172/229 = 75%**, gate floor 172.

> Implementation status (v4.73, **implementation + host verification complete**): **review closure** of v4.70/v4.71 (1×P1 + 5×P2, all on the "verification scripts must not lie" side). ① v91's `fail()`/`skip()` exits now uninstall uniformly (`installedSlots` + `installSlot`/`uninstallSlot`), so failures no longer leave rewritten JNIEnv table slots for later scripts; ② array region wrappers no longer falsely report `ok=false` for zero-length no-buffer calls such as `(arr, 0, 0, NULL)`; ③ the array-region section adds capability prerequisite checks — old agent (status lacks these slots) or old APK (fixture method absent) goes SKIP, only "fixture ran through but return code is wrong" is FAIL; ④ the section's event window also prints capture health (dropped/backlog/complete), so missing events immediately distinguish "ring was flushed"; ⑤ fixture `jniArrayRegionProbe` clears the pending exception immediately and returns on any per-section allocation failure, no longer continuing to call JNI with an exception; ⑥ v90's field-accessor list gate changes from "non-empty" to "exactly 36 entries". MCP `jni_env_hook` description updated to the current capability surface and wildcard form.

> Implementation status (v4.74, **implementation + host build passed, physical-device verification pending**): the array-element family's **device evidence path**. Sandbox fixture `Detection.jniArrayElementsProbe` runs, for each of the seven types, the cycle "Set seed → `Get<Type>ArrayElements` → modify element 0 → `Release(...,0)` → `Get<Type>ArrayRegion` read back", and the readback uses `memcmp` byte-by-byte against "the value it should have become" (not "different from the old value counts as pass"); plus one round of `int[]` + `JNI_ABORT`, whose readback must still be the old value — **the hook must not turn abort into commit**. All pass returns `0xAD80FF`. v91 adds section `(3h)`: capability prerequisite (old agent → SKIP), missing fixture (old APK → SKIP), install the 14 table entries one by one, assert each entry's own event shape (`len`/`elements`/`isCopy` or `mode`/`first`), exact per-type match of copyback preview, the abort round must show `mode=2(abort)` with the preview carrying the discarded values, then uninstall one by one; fixture and declarations have passed host build (`.so` exported symbols and `Detection.class` both checked).

> Implementation status (v4.75, **implementation + host verification complete, physical-device verification pending**): **array creation / length / object arrays / `AllocObject` enter the table**. Added 13 slots: `NewBooleanArray`…`NewDoubleArray` (8, event `len=N -> 0x..`), `NewObjectArray` (with element class name `elem=Class`), `GetArrayLength` (`array=.. len=N`), `GetObjectArrayElement` (`array=.. index=N -> 0x..`, **NULL elements are legal** so `ok` follows exception state, text distinguishes `(null element)` and `<call failed>`), `SetObjectArrayElement` (`array=.. index=N value=0x..`, `ArrayStoreException` recorded as failure), `AllocObject` (`class=Class -> 0x..`, allocation without calling the constructor). `New*Array`/`AllocObject` take `ok` as `!failed && result != NULL`, not recording "did not create" as success. Signatures pinned by 13 `_Static_assert`s, indices 27/171–182 machine-checked by v90, coverage **185/229 = 81%**, gate floor 185; remaining blind spots (`CallNonvirtual*` 30, strings 6, reflection bridge 4, `FatalError`/`UnregisterNatives`/`ExceptionCheck`) tracked by v90's uncovered list.

> Implementation status (v4.76, **implementation + host verification complete, physical-device verification pending**): **the full `CallNonvirtual*` three-form family + table/enum consistency hard constraint**. Added 30 slots (`CallNonvirtual{Object,Boolean,Byte,Char,Short,Int,Long,Float,Double}Method` + `CallNonvirtualVoidMethod`, each varargs/V/A), events append `via=<class>` after the member label (the implementation class specified by the caller — key information for nonvirtual calls). Also fixed two real defects: ① **latent bug**: `ENV_SLOT_CallStaticVoidMethod_end` as the "arithmetic anchor" still occupied an enum value, making the 36 field accessors' enum values one larger than their positions in `g_env_hooks[]` since v4.55; the install path "look up table position by name → switch on enum value to get table entry" was therefore misaligned: **the first field slot `GetObjectField` fell into `default` and was rejected with `table entry unavailable`, while the other 35 silently bound to the "previous field's" table entry and wrapper** (requesting `GetIntField` actually hooked `GetShortField`'s slot and wrapper), yet the event name was written as the requested field — the named field's real table entry was untouched and its calls produced no events, meaning field hooks, `setValue` rewriting, and field digests never actually worked. v4.81 makes the last family's V/A real enums, the field block falls back to 179–214 matching the table one-to-one, and adds a group base address assertion (see v4.81); ② the Call* family varargs form lacked the `g_env_hook_in_ours` check (V/A had it), so the agent's own internal `CallObjectMethod` when resolving class names was recorded as a target event. Safety net: `g_env_hooks[]` changed to an unsized array with two new compile-time invariants (table length == `ENV_HOOK_MAX`; last field slot == `ENV_HOOK_MAX-1`), turning enum/table drift from silent truncation into a one-line compile error. Indices 64–93 machine-checked by v90, coverage **215/229 = 94%**, gate floor 215; remaining 14 items in v90's uncovered list.

> Implementation status (v4.77–v4.79, **implementation + host verification complete, physical-device verification pending**): **JNIEnv table wrap-up**. v4.77 adds 6 string-family slots (`NewString` with `len/text` preview, `GetStringLength`/`GetStringUTFLength`, `ReleaseStringUTFChars`, `GetStringCritical`/`ReleaseStringCritical` — the critical pair **does not call any JNI function inside the critical region**, using "NULL means failure" instead of `ExceptionCheck`); v4.78 adds 5 reflection-bridge and unregister-side slots (`FromReflectedMethod`/`FromReflectedField` output `mid`/`fid` for linking with host ID-query events, `ToReflectedMethod`/`ToReflectedField` carry class name and static flag, `UnregisterNatives`); v4.79 adds the last 2 slots: `FatalError` (event written first, original never returns, best effort) and `ExceptionCheck` (the target's own checks record `pending=true/false`; **all of the agent's own exception checks switch to `adh_jni_exception_check()` calling the saved original directly** (not only this file: 52 calls across 8 other modules switch too, declared in `jni_env_hooks.h`), neither entering the table nor mis-recorded). v90's coverage wording is thus closed: **228/229 table entries hookable**, the sole unhooked `RegisterNatives` is covered by the entry inline hook in `jni_hooks.c`, and the script explicitly lists it as `COVERED_ELSEWHERE` and reports FAIL for "unhooked and unclassified" entries; indices machine-checked one by one (`checked 228 indices`), floor 228.

> Implementation status (v4.81, **implementation + host verification complete**): **review corrections + make "whole-block shifting" a compile-time failure**. ① Fact correction (independent recomputation by subagent): the symptom of field misalignment was not "all rejected" — only the first field fell into `default` and was rejected, while the other 35 silently bound to the previous field's table entry and wrapper (the event name was the requested one); stating this correctly matters more than understating the bug. ② Attribution correction: total-count assertions cannot catch whole-block shifting (always true for a fixed-length array; the last-field assertion also holds under misalignment), and what actually errors is the intermediate `-Warray-bounds`. ③ Added group base address assertions (`CallObjectMethod == ENV_FIXED_SLOTS`, `CallNonvirtualObjectMethod == CallStaticVoidMethod + 3`, `GetObjectField == CallNonvirtualVoidMethod + 3`, `SetStaticDoubleField == GetObjectField + 35`), so whole-block shifting fails compilation here. ④ The last family's V/A changed to real enums (arithmetic aliases deleted). ⑤ Added signature proof for the Call*/CallNonvirtual families: 31 families × 3 forms = 93 `_Static_assert`s (previously 0; wrappers cast `void*` into the table, so a signature error would only blow up on a target call).

> Implementation status (v4.82, **implementation + host verification complete, physical-device pending**): **single source for fixed slots + runtime layout self-check**. ① The enum values of fixed slots and the installable name table were two hand-written lists (v90 only checked "name↔spec index" and could not find order differences); now one `ADH_FIXED_SLOT_LIST` expands the enum, name table, and `env_slot_name()` expected names together; **also fixes the misalignment introduced in v4.75**: those 13 new slots had different insertion positions in the enum and list, causing **five** slots `GetArrayLength`/`NewObjectArray`/`GetObjectArrayElement`/`SetObjectArrayElement`/`AllocObject` to hit the neighboring case (the same kind of silent misalignment as the field family). ② Added runtime self-check `env_hook_layout_ok()`: compare "enum name vs table name" position by position; on mismatch **refuse install/uninstall** (status still passes and reports `layout`/`layoutError` in the reply) and report index N and both names (result cached). ③ v90 parses the new list and asserts fixed slots are exactly 99 entries.

> Implementation status (v4.83, **implementation + host build passed, physical-device verification pending**): **device evidence path for those 56 slots in v4.75–v4.79**. Sandbox fixture `Detection.jniFamilyProbe` walks through deterministic values: the eight `New<Type>Array` + `GetArrayLength`, `NewObjectArray` + object array element read/write (including legal NULL elements), `AllocObject`, the three forms of `CallNonvirtualObjectMethod` (added `JniNonvirtualBase/Child`; a nonvirtual call must return the parent implementation `base:t` — a hook breaking dispatch is exposed immediately), reflection bridge (`FromReflected*` id must equal `GetMethodID`/`GetFieldID` results, names returned by `ToReflected*` must be correct), string family (`NewString`/`GetStringLength`/`GetStringUTFLength`/`GetStringCritical`/`ReleaseStringCritical`/`ReleaseStringUTFChars`) and `ExceptionCheck`; all pass returns `0xAD91FF`. Section `(3j)` of `tools/verify_v91_jni_env_fields.sh` installs 29 slots, triggers the fixture, asserts event content one by one (`via=`, `(null element)`, `static=0 -> 0x`, `text="ADH42"`, `pending=false`, etc.), then uninstalls one by one; `FatalError`/`UnregisterNatives` only verify install/uninstall (cannot be triggered on a live process). Boundary truthfully recorded: CallNonvirtual triggers only the Object form; the other 27 return types rely on the same macro generation + 93 signature assertions.

> Implementation status (v4.84, **implementation + host verification complete**): **v90 wiring and event-emission gate**. ① Wiring: every fixed slot must have a case in both `env_hook_slot()` and `env_hook_wrapper()` switches, and field accessors and the whole Call family must have the corresponding macro expansions — an error such as "name in the list but no case" (which previously failed loud only on device) now fails at the host gate (negative control: delete `FatalError`'s slot case → `FAIL fixed slots with no dispatch case`). ② Event emission: every wrapper-generating macro and hand-written wrapper must contain `env_note(`/`call_emit(`, preventing empty-shell slots that "installed but never emit events" (currently 0).

> Implementation status (v4.85, **implementation + host verification complete, physical-device pending**): **attribution hygiene**. `adh_jni_ours_enter()/adh_jni_ours_leave()` (nestable, save/restore) are built into the three helpers in `jni.c` (`adh_jni_app_class_loader`/`adh_jni_class_name`/`adh_jni_load_app_class`), so that JNI lookups they produce **regardless of who calls them** (wrapper, RegisterNatives hook callback, `java_call`/`object_inspect`/`java_trace` command paths) are no longer recorded as target events — after hooking `FindClass`/`GetMethodID`/`CallObjectMethod` slots, the instrumentation's own class-name resolution originally polluted the event stream. Also fixes the crash hazard in `adh_jni_load_app_class` where the `FindClass` result was passed to `GetMethodID` without a null check (returns NULL on failure). Boundary truthfully recorded: the one call actively triggered by the agent still appears as an ordinary event, with no origin marker for now.

> Implementation status (v4.86, **implementation + host verification complete, physical-device pending**): **fourth review closure**. ① **P1**: `adh_jni_exception_check()` missed two C++ modules (`java_lsplant.cpp` 17 places, `java_enum.cpp` 11 places, and did not include the header; the suppression flag is C-side file-static) — now both files include `jni_env_hooks.h` and all switch to the helper; also added `adh_jni_exception_clear()` (`ExceptionClear` is equally a hookable slot) and switched 16+8 C++ places, so ADH's own exception traffic truly stays out of the event stream. ② **P2**: `GetStringChars`/`GetStringCritical` previews no longer rely on the "NUL-terminated" assumption — first get `GetStringLength` (outside the critical region, with a guard) then truncate by the real length; fixed-slot dispatch cases become list-driven (removing the silent misalignment where "case and wrapper mismatched but signatures match"), v90 wiring gate checks macro-body name↔field/wrapper pairing (with negative control); doc wording corrected: 31 families/93 signature assertions, layout self-check refuses install/uninstall (status passes and reports `layout`), v4.75 affected slots 5 (including `AllocObject`).

> Implementation status (v4.87, **implementation + host verification complete**): **HTTP route gate for device scripts** (`tools/verify_v94_device_script_routes.sh`, wired into `verify_all.sh`). The daemon declares 88 `/api/` routes and acceptance scripts reference 82; it checks one by one that "every `/api/...` referenced by a script has a serving route" (prefix routes match by prefix; static fallback routes like `/` are excluded, otherwise every path would "have a service"); paths in comments are stripped first so prose is not treated as an endpoint. Negative control: injecting a nonexistent route reference makes it FAIL. Also reports "api routes not referenced by any acceptance script" (currently 5: `/api/native/stealth`, `/api/native/hook_all`, `/api/native/backtrace`, `/api/file/probe`, `/api/skills`), informational only. Gate scale becomes **116 scripts = 32 host + 84 device**.

> Implementation status (v4.88, **implementation + host verification complete**): **"a wrapper may only talk about its own slot" gate**. Every `ENV_SLOT_X` appearing inside a hand-written wrapper must match its own name, and macro-generated wrapper bodies must not contain the literal `ENV_SLOT_<name>` (the slot can only come from the parameter) — this closes the last class of silent error: "signatures/wiring/layout all right, but function body writes the wrong slot constant" (previously only the device evidence section could catch it). Negative control: pointing `GetVersion_wrapper`'s `env_note` at `ENV_SLOT_FindClass` makes it FAIL.

> Implementation status (v4.89, **implementation + host verification complete, physical-device pending**): **fifth review closure**. ① C-side attribution gap for `ExceptionClear`: 60 direct table calls (52 across 8 C modules + 7 in this file, 1 fallback inside the helper retained) switch to `adh_jni_exception_clear()`; the two places in vendored LSPlant (`art_method.hpp`/`jni_helper.hpp`) are handled by patch No. 4 newly added in `tools/fetch_lsplant.sh` (inject declaration + replace calls + exit if ineffective); the vendor tree is gitignored and the patch replays on fetch. ② Two false negatives in the home gate: family base form pairing regex now semicolon-anchored (the old `\b` matched `name##V`) plus an `&name##_wrapper;` check; install path adds a wrapper pointer null check (`adh_swap_pointer_in_ro_page` accepts NULL, so a missing case would write NULL into the ART table). ③ Preview-length pre-query gets an `env_budget_left()` gate; reactivation verifies the table entry still points to this wrapper; v91 `(3i)` asserts `layout == "ok"`. ④ Wording correction: the last "84 entries" → 93, old name `env_exception_pending` → `adh_jni_exception_check`.

> Implementation status (v4.90, **implementation + host syntax/gate passed, physical-device verification pending**): **device evidence path for `file_probe`** (the v4.87 route audit found 5 unreferenced api routes; 4 of their capabilities are covered by the MCP surface, and `file_probe` was the only one truly without an acceptance path). `verify_v87_device_probe_fs.sh` adds section 5: assert all five symbols resolve to nonzero addresses, `modules` is non-empty and all `.so`, and at least one module holds one of them (prints hit counts per symbol; does not assert a specific module because import structure varies by ROM).

> Implementation status (v4.91, **implementation + host verification complete, physical-device pending**): **truthful reporting on the capability surface** (3 P1s from the seventh review). ① Memory path: agent `read` carries `requested/short`; daemon `readMemEx` provides `complete/requested/read`, `reconstructSo` validates each PT_LOAD by full-range read (short read throws), `dumpRegion` validates size and includes `requestedSize/complete` in meta, all three exits report as-is; `/api/module/dump` module name matching is "exact → unique lenient → ambiguous 409". ② syscall digest `counters {hits, throttled, emitted, source}`: agent `native_hook` status is authoritative; when status is unavailable fall back to event deltas and label the source. ③ QBDI trace `seen/cap/truncated` (`count` always equals the carried count) + all lifecycle calls checked; daemon `traceCompleteness()` writes truncation as a digest note.

> Implementation status (v4.92, **implementation + host verification complete, physical-device pending**): **remaining P2 closure of the seventh review**. ① `native_call`: address strings strictly require the whole string to be consumed (`0x1234zz` no longer treated as `0x1234`), and after the call a pending Java exception is checked and returns `ok:false, pendingException:true` (value still returned but marked untrustworthy). ② Module name resolution unified in `resolveModule()` (exact → unique suffix → unique contains → ambiguous throws), shared by `liveDisasm`/`syscall_watch`/`/api/module/dump` (the latter returns 409 + candidates on ambiguity); `liveDisasm` rejects non-positive/NaN size and out-of-range offset. ③ automation requires device reply `ok === true` (a partial frame omitting `ok` no longer resolves as success). ④ `phone_task`/`phone_skill run` add an overall limit `timeoutMs` (default 120s, clamped 5s–10min), each step/retry clamped by remaining budget, exhaustion returns `timedOut:true` and which step it stopped at. ⑤ `/api/module/dump` meta is labeled "memory-reconstructed, not a disk copy". Boundary (not fixed, truthfully recorded): the raw-address path of `native_call` has no liveness check and no call timeout.

> Implementation status (v4.93, **implementation + host verification complete**): **daemon-side event ring eviction enters the digest wording**. `state.ts` adds `captureStoreStats()` (cumulative pushed / evicted, current retained / retain, oldest retained record timestamp); `syscall_digest` reports "agent ring loss" and "daemon store eviction" separately in notes, and only warns when the requested window is actually affected (no window = all retained records; names it when `sinceMs` is earlier than the oldest retained record). New unit test `capture_store.test.ts` covers eviction counting and restoration.

> Implementation status (v4.94, **implementation + host verification complete, physical-device pending**): **liveness check for raw addresses in `native_call`**. New pure function `classifyAddress()` (mapped/executable/path, end-exclusive, invalid input unmapped); when `native_call` handles raw `addr` it first reads maps: unmapped or non-executable is always `ok:false` with a reason (previously it jumped straight in and crashed in the target); the `module+symbol` path already re-resolved maps each time. Still not done: the call itself has no timeout (the daemon gives up waiting but the agent blocks inside the called function; an agent-side watchdog is needed).

> Implementation status (v4.95, **implementation + host build/gate passed, physical-device verification pending**): **`native_call` watchdog**. The target call now runs on a separate thread; the command thread waits with `pthread_cond_timedwait` for 15s (earlier than host's 20s); timeout returns `ok:false, timedOut:true, watchdogSeconds:15` (the call still runs in the target, result unavailable, session remains usable), success returns `timedOut:false`. The pending-Java-exception check moves into the worker (exceptions are per-thread); the timeout path deliberately leaks the job to avoid use-after-free. Sandbox fixture `adh_slow_leaf()` + new `verify_v49` section assert `timedOut` and "subsequent ping still succeeds". The worker cannot be cancelled (waits for the target function to return) — what this version guarantees is session usability and truthful reporting. **Cost (wording completed in v5.00)**: issuing another `native_call` after a timeout may leave two calls running in the target at once; each unreclaimed worker occupies one thread stack; starting in v5.00 the agent counts with `ADH_NATIVE_CALL_MAX_OUTSTANDING=4` and rejects new calls beyond it (fail-loud), rather than slowly filling the target with threads.

> Implementation status (v4.96, **implementation + host verification complete**): **eighth review closure**. ① dump dedup recomputes `size/requestedSize/complete` for **this** request (previously hitting an old artifact borrowed the old meta, turning a short read back into "complete"). ② All `phone_task`/`phone_skill` timeout and retry parsing switch to NaN-safe `finiteNumber()` (`Number('abc')` once disabled the deadline and made wait poll forever; the MCP layer does no schema validation). ③ syscall `counters` adds `basis` (cumulative since install / window lower bound) and writes it into notes; `qbdi_trace` adds early exit for a too-small reply buffer; `phone_task` reports `timedOut:true` rather than an ordinary step failure when the budget runs out; `captureStoreStats(session)` supports per-session statistics, and the eviction explanation is extracted as `storeLossNote()` shared by syscall/java/field digests.

> Implementation status (v4.97, **implementation + host verification complete**): **single source for `native_call` address guard**. v4.94 only added the liveness check to the MCP handler; the REST route (the path device scripts use) still passed through; now the shared `assertCallableAddress(sid, addr)` is extracted (empty address passes through to module+symbol; otherwise read maps and judge "unmapped/non-executable") shared by MCP and REST, so the two sides no longer diverge.

> Wording revisions (**confirmed 2026-10-01 and merged into the body**, no second plan kept): ① removing signature-facing adversary surface → §26.3;
> ② problem alignment (no Frida feature-table alignment) → §1.3; ③ SKIP semantic layering + ⑤ verification states clearly "what is scanned" + ④ no samples, no schedule → §22.3;
> ⑥ hook slots expressed as product semantics → §21.2; ⑦ agent command-port trust model → §20.1 (closed with the TCP 8761 deletion: the command port exists only on the local abstract UDS, dialed in with authentication by the Device Daemon).
>
> Implementation status (v5.03, **implementation + host verification complete, physical-device pending**): **eleventh review closure (1 P1 + 7 P2s)**. ① **Throw** when raw `map_list` is incomplete (previously it continued rebuilding with the entries read and reported `mapRebuilt:true`, silently missing types in the new map); ② `verifyDexLayout` adds `file_size` and `data_off+data_size` consistency, requiring the non-zero fixed areas in the header (string/type/proto/field/method/class_def + string_data) and all referenced class_data/code_item areas to appear in the map; ③ captures with duplicate midx report `duplicateCaptures`; ④ replies of `/api/dex/rebuild`, `/api/dex/recover`, and MCP `dex_recover` complete with `mapRebuilt/mapEntries/relocated*/unmatchedCaptures/skippedCaptures/duplicateCaptures/layout`; ⑤ add `p > buf.length` bounds to 5 inline class_data loops (a malicious `dm/vm` could once spin the request thread for ~60s/class); ⑥ REST `native_call`/`native_hook` also send raw addr through the guard (`addr:0` fallback previously only took effect in MCP); ⑦ `num.ts:cursorNumber()` unifies cursor semantics (null/''/[] and non-finite values all treated as absent, avoiding `Number(null)===0` turning the time window into full range).
>
> Implementation status (v5.02, **implementation + host verification complete, physical-device pending**): **tenth review closure (1 P1 + 9 P2s)**. ① `/api/dex/method_code`'s `recovered` counts only items that truly walk through, `empty = count - recovered - unresolvable` (the three always sum to `count`); ② `extractMethodCode` validates the item before reading the header — an out-of-range `code_off` no longer turns "each method reports truthfully" into a 500; ③ added `codeItemEnd()` (walks without copying hex) for coverage and layout self-check; ④ LEB decoding adds `p < buf.length` bounds and an EOF sentinel; ⑤ `missingTotal` is separated from the `missing` list capped at 5000, and `stillMissing` uses it; ⑥ rebuild returns `skippedCaptures` (empty captures are no longer silently dropped); ⑦ agent-side `native_call` outstanding count now counts before creating (rolls back on create failure); ⑧ the last two NaN spots on the phone surface use `finiteNumber`, `phone_wait` treats a non-numeric cursor as absent; ⑨ `addr:0` is treated as no address and falls back to module+symbol; ⑩ rebuild errors in `/api/dex/recover` map to 422.
>
> Implementation status (v5.01, **implementation + host verification complete, physical-device pending**): **WS-E slice 2: rebuild the dex map_list**. Rebuild no longer "appends after the old map"; instead it writes **every referenced** code_item (4-byte aligned) and class_data item to the end of the file, appends a new map_list listing these two areas, and points each `class_def.class_data_off` and each method's `code_off` at the new copy (old copies become unlisted slack, growing the file: 9,604,000 → 13,215,556 B). Added `readClassDataItem()` and `verifyDexLayout()`: map unique and ordered, both areas walk through item by item, class_def and code_off land on listed entries, checksum/signature match the bytes; rebuild reply carries `layout{ok,errors,mapEntries,classDataItems,codeItems}` and `mapRebuilt/mapEntries/relocatedCodeItems/relocatedClassData/unmatchedCaptures`. Verification: `verify_v96_dex_map.sh` (including truncation/tampering negative controls) + v12/v13/v95. WS-E has only cdex/041 left (needs samples → PENDING).
>
> Implementation status (v5.00, **implementation + host verification complete, physical-device pending**): **ninth review closure (1 P1 + 9 P2s)**. **P1**: host guard and agent address parsing rules differed (guard `parseAddress()` parses bare digit strings as decimal, agent `strtoull(...,0)` treats leading 0 as octal), so `"010000000000"` was validated as `0x2540be400` while calling `0x40000000` — `assertCallableAddress()` now returns the **normalized `0x…`** (`normalizeAddressForAgent()`), both MCP/REST send this string, and whitespace-trimmed empty strings go to module+symbol; the agent's `native_call` addr branch also adds `adh_addr_is_executable()` (the agent port can be dialed directly, so it cannot rely only on the host guard). **P2**: guard covers raw addr in sites/vtable, only effective on `action=hook`, guard and dispatch share the same session; agent-side unreclaimed worker cap 4 (retries against a function that never returns no longer pile up threads); watchdog window covers only the call itself — the worker publishes `call_done`+result before running the JNI probe, and if the probe does not finish in the window returns `exceptionProbe:"unavailable"` + the call result (no longer reporting a returned call as "still running"), and attach failure is no longer silently treated as "no exception"; `/api/module/dump` dedup hit recomputes source/complete/session/tag/addr for this request; remaining NaN on the phone surface (intervalMs/lookbackMs/stableMs/maxScrolls/maxNodes/maxTextLength) uniformly goes through `num.ts: finiteNumber()`; corrected the old text "hooking an unmapped address crashes" (the agent has rejected it first since `88e8e75`; the value of the host guard is earlier, more consistent error reporting).
>
> Implementation status (v4.99, **implementation + host verification complete, physical-device pending**): **WS-E slice 1: try/catch code_item**. `readCodeItem()` walks the full header + insns + 4-byte-aligned `tries[]` + `encoded_catch_handler_list` per spec (sleb128 handler size, type/addr pairs, catch-all); methods with `tries!=0` are no longer silently skipped (sandbox dex 1166/46228). Unsolvable items go through **explicit `unresolvable`**: not counted present in coverage, listed in `missing` with a reason (cap 200 entries), and the recovery report likewise lists failure reasons; `rebuildStandardDex` validates before injection that a capture is a complete code_item (truncated → 422), no longer appending partial bytes into the new dex. `/api/dex/method_code` supports `limit` (default 200, max 5000). Verification: `verify_v95_dex_trycatch.sh` (host, including negative control) + `daemon/test/dex_codeitem.test.ts`. Still not done: rebuild's map_list reconstruction, cdex/041 (needs samples, PENDING).
>
> Implementation status (v4.98, **implementation + host verification complete**): **same guard covers `native_hook mode=inline addr`**. Both the MCP and REST paths first call the shared `assertCallableAddress()`, with guard text made neutral to serve both "call or hook" actions; `jni_onload action=call` accepts only module (resolves symbol internally) and therefore does not need the guard. (v5.00 correction: the agent has rejected unmapped/non-executable inline targets with `adh_addr_is_executable()` before any patch since `88e8e75`, so "crashes in the target" is not a fact — the value of the host guard is **earlier, more consistent** error reporting; `mode=sites|vtable` also accept raw addr and have gone through the guard since v5.00.)

> Implementation status (v4.80, **implementation + host verification complete, physical-device verification pending**): **JNIEnv status is filterable and self-reports completeness**. After table entries grew to 228, the whole-table reply exceeded the old 32 KB buffer and was **silently truncated** (only some slots returned with no explanation — a verifier would read "missing entries" as "not installed"). Now `action:status` uses `function` as a filter (same syntax as install: exact name / prefix / `*suffix` / `*contains*` / `all`·`*`), plus keyword `installed` (installed slots only); parsing and matching share the install path's implementation, the reply carries `total`/`matched`/`emitted`/`truncated`, and the 128 KB buffer (protocol length framing, 64 MB cap) is enough to bring the whole table back at once. Install/uninstall explicitly error on the `installed` keyword (it is a status filter, not a slot name). MCP description updated; v91 adds a `(3i)` device section asserting consistency of the three views.

> Implementation status (v4.66, **implementation + host verification complete**): **JNIEnv coverage becomes a number** + two review P1 closures. ① Event trustworthiness: string copy/pin wrappers **no longer read the buffer** when the call throws (on out-of-bounds ART does not write buf, so reading it treats uninitialized memory as evidence), failure events state `<copy failed, buffer untouched>` and `ok=false`; `capacity=0` is explicitly marked ambiguous. ② v91 asserts the three string readers **individually** (independent code paths must each be proven), and magic numbers are removed. ③ `verify_v90_jni_table_abi.sh` outputs `coverage: N/229` and the uncovered list (then 119/229 = 52%, floor 115), so "the whole JNIEnv table is hookable" now has a trackable number and a to-do list.

> Implementation status (v4.65, **implementation + host verification complete, physical-device verification pending**): **the pinned Java string pair**. `GetStringChars` (event carries `string=.. isCopy=.. text="…"`, bounded preview up to 24 chars stopping at the string's own terminator) and `ReleaseStringChars` (event carries `string=/chars=`) complete the "get internal pointer directly" string-reading path; JNIEnv table 117 → **119 slots**, indices 165/166 machine-checked against NDK `jni.h` by `verify_v90_jni_table_abi.sh`, signatures pinned at compile time by `_Static_assert`. Sandbox probe and v91's `(3f)` section extended in sync.

> Implementation status (v4.64, **implementation + host verification complete, physical-device verification pending**): device verification path completed for the 5 table entries from v4.63 — sandbox native probe `Detection.jniStringProbe` (one copy each via `GetStringRegion`/`GetStringUTFRegion` + one each of `NewDirectByteBuffer`/`GetDirectBufferAddress`/`GetDirectBufferCapacity`) and Kotlin declarations have passed host build (`build_detect.sh` + `:app:assembleDebug`); v91's `(3f)` section installs/triggers/asserts event content (`text="…"`, `address=`, `capacity=64`)/uninstalls one by one, and includes it in pass.

> Implementation status (v4.63, **implementation + host verification complete, physical-device verification pending**): **JNIEnv adds 5 more table entries** — `GetStringRegion`/`GetStringUTFRegion` (native copies a Java string into its own buffer; events carry `string=0x.. start/len` and bounded text preview, UTF-16 24 chars / UTF-8 48 bytes, non-printable as `.`) and the direct-buffer trio `NewDirectByteBuffer`/`GetDirectBufferAddress`/`GetDirectBufferCapacity` (events carry `address/capacity`). Slots 112 → **117** (18 fixed + 21 families ×3); signatures pinned at compile time by `_Static_assert`, indices machine-checked against NDK `jni.h` by `verify_v90_jni_table_abi.sh` (`checked 117 indices`). Remaining table entries (`GetStringChars`/`ReleaseStringChars`, `GetJavaVM`, `NewWeakGlobalRef`, `ExceptionOccurred`, etc.) are still blind spots and can be added by the same mechanism.

> Implementation status (v4.61, **implementation + host verification complete**): **field digest distinguishes "rewritten writes"**. `jni_field_digest` now parses `value=<applied value> requested=<original value>`: top level gives `rewrittenSamples`, each group gives `rewritten` and `lastRequested`, `lastValue` is fixed to **the value the target finally stored**, and notes name "N writes were overwritten by active setValue" — "the target wanted to write 7, we wrote 42" is itself a conclusion of this kind of analysis and must not be mixed into ordinary writes. Unit tests 5 → 7; MCP description updated.

> Implementation status (v4.60, **implementation + host verification complete**): **closure of the coverage feature**. REST `/api/jni/env_hook` adds `setValue` forwarding (v4.58 only wired MCP; device scripts use REST and therefore could never pass), and a generic parameter-surface check is added on the host side — every property name in the MCP schema must appear in the corresponding REST handler (v92 now prints `forwards all N MCP parameters`). `setValue` switches to strict parsing (the whole string must be a number; sync to the integer slot only when float-parseable), and range-checks by target field type (Boolean 0/1, Byte/Char/Short/Int respective ranges, Float/Double must be finite), out-of-range fails loud rather than silently taking modulo; `override_active` changes to release/acquire publication, and status holds the same lock when reading override.

> Implementation status (v4.58, **implementation + host verification complete, physical-device verification pending**): **JNIEnv field writes can be rewritten**. `jni_env_hook` adds `setValue` (numeric, single slot): the `Set<Type>Field` wrapper replaces the written value before calling the original function, the event gives `value=<applied value> requested=<original value>`, and the override state is cleared on uninstall; only boolean/byte/char/short/int/long/float/double are supported (object fields need references the agent does not hold, rejected directly), and `setValue` + wildcard mode is also rejected. The override value is parsed at install time into one integer and one float copy, zero parsing on the hot path. Also closes review P2s: ID queries no longer report ok:1 on "no exception but NULL returned", budget exhaustion no longer marks a successful call ok:false, and two ID wrappers add `_Static_assert` signature checks.

> Implementation status (v4.57, **implementation + host verification complete, physical-device verification pending**): **JNIEnv hook selector adds suffix/contains matching**. Previously only prefix wildcard (`CallIntMethod*`), with no way to install all 36 field accessors at once. Now `"*"`/`all` = all, `Call*` = prefix, **`*Field` = suffix** (hook the entire field family at once), **`*Field*` = contains** (hits both `GetFieldID`/`GetStaticFieldID` and accessors — the combination field-digest name resolution needs); matching uses bounded comparison (no reliance on substring NUL termination), hit/failure counts and first failure reason are reported as before, and the four modes are stated in the MCP description. Device script v91 adds an assertion: after one install with `*Field`, status shows ≥ 36 slots whose names end in `Field` and are `installed`, then uninstalls them all with the same pattern.

> Implementation status (v4.55, **implementation + host verification complete, physical-device verification pending**): **36 JNIEnv field-accessor slots**. The path where native code reads/writes fields through `env->Get/Set<Type>Field` (instance + static, 9 types) was previously invisible — `object_set` only covered the reflection path. Slots expand from 76 to **112**: one list macro drives enum, name table, struct field case, and wrapper dispatch together; each wrapper forwards to the original and records a `field=0x.. value=..` event, retaining the reentrancy guard / event budget / RELRO restore. Three layers of safety: `_Static_assert` pins wrapper signatures at compile time, `tools/verify_v90_jni_table_abi.sh` pins indices to SDK `jni.h`, and install-time offset mismatch rejects the patch. Sandbox adds `HeapProbe.sCounter` and native probe `Detection.jniFieldProbe`; device script `tools/verify_v91_jni_env_fields.sh` verifies event content, table page read-only, and uninstall restore.

> Implementation status (v4.54, **implementation + host verification complete**): **ABI machine-check of the JNIEnv slot table**. A wrong index hits a neighboring JNI function (affecting every JNI call in the target), so before extending slots, turn index correctness into machine-checkable evidence: `tools/verify_v90_jni_table_abi.sh` parses the `JNINativeInterface` field order from NDK `jni.h` (233 slots), compares it entry by entry with the agent's `env_hook_spec_index()` (including both call-family macro expansions), and checks every slot to install has an index; it also pins the indices of the 36 field accessors to be used next, preventing hand-copying errors in implementation or docs.

> Implementation status (v4.53, **implementation + host verification complete, physical-device verification pending**): **live objects go from "can read, can call" to "can write"**. `object_set{className, field, targetField, value}` (MCP + `POST /api/object/set`) follows the static-holder convention of inspect/invoke and **strictly parses** by declared field type (boolean accepts only true/false/1/0/yes/no; int/long/float/double use full parsing + range and `isfinite` checks — typos, overflow, partial parsing are all rejected, never silently writing 0), returning before/after with read-back verification; final fields (Kotlin `val`) are first checked with `Modifier.isFinal` and explicitly errored, and overly long arguments also fail loud rather than writing a truncated value. Device script `tools/verify_v89_object_set.sh` flips three mutable fields on `HeapProbe.sConfig` and reads them back, and also requires final fields to fail loud. Field lookup and `object_inspect` enumeration both **walk the superclass chain** (`getSuperclass()` upward), each record carries its declaring class; boundary: only reflection-visible fields are covered, direct `iget/iput` and JNIEnv `Get/Set*Field` are still outside the observation surface (the latter is the candidate JNIEnv slot work in v4.54+).

> Implementation status (v4.52, **implementation + host verification complete, physical-device verification pending**): **hook slot budget goes from "hidden in failures" to visible and honored by tools**. Agent `native_hook status` adds `slots{max,used,active,free,byMode{got,inline,sites,vtable}}`, where **`used` = consumed slots** (soft-unhooked inline hooks keep stubs and slots until hard unhook releases them), `free = max - used` is the real headroom, and `java_hook status` adds `maxHooks`; host `native_hook_all` reads status once first and decides how many to install in this batch with pure function `effectiveBatchLimit(requested, freeSlots)` — when `free < requested` it truncates and explains via `limitReason`, **and `free == 0` fails loud directly** ("unhook something first") rather than failing per symbol; old payloads that do not report a budget fall back to the requested value with a note, negative budgets are rejected as "agent report corrupted" (no longer disguised as 0 free), and the response carries `effectiveLimit`/`requestedLimit`. **Install failure no longer burns slots**: reserved slot (`active==2`, never published) returns `used` on the failure path, otherwise 16 failures would eat the whole budget. Unit tests 7 → 9 (truncation/blocking/fallback/clamping/corrupted budget), and `tools/verify_v84_native_hook_all.sh` adds assertions that "agent must report slots, daemon must get budget via status, response must carry limitReason".

> Implementation status (v4.51, **implementation + host verification complete**): **strings in vendored LSPlant are cleaned too** — `tools/patch_vendor_signatures.sh` (idempotent + `--check`, called by `tools/fetch_lsplant.sh`) changes `ScopedSuspendAll("LSPlant Hook")`, LSPlant's log tag, and the **runtime-generated dex source name `"lsplant"`** to neutral values; the scanner promotes `LSPlant`/`lsplant` to MUST_BE_ABSENT, and the gate additionally runs a vendor check (forgetting to patch after re-fetch surfaces it). Dobby (prebuilt AAR) and exported/Java bridge remain within budget.

> Implementation status (v4.50, **implementation + host verification complete, physical-device verification pending**): **string-level signature removal + signature gate**. The agent runs inside the target process, and `.rodata` is memory the target can read itself, so "which strings remain" must be **measurable**: `tools/scan_agent_signatures.sh` splits into two classes — MUST_BE_ABSENT (our own identity strings, must be 0) and BUDGETED (cannot be changed yet, with a decrease-only cap + stage 2 fix). Stage 1 is at zero: 7 `ADH_*` log tags → neutral `rt.*`; Host ADH Daemon / ADH wrapper / `lsplant::` / `Dobby*` / `fetch_*_dobby|lsplant.sh` in our own copy → neutral; fixture defaults removed **across the whole chain**: agent's `qbdi_trace` fails loud directly when symLib/symbol is missing, MCP `qbdi_trace`/`trace_digest` schema also makes symLib required, REST route returns 400 on missing params (previously defaults merely moved to the daemon, manifesting as "symbol not found" on real targets); `verify_v02_so.sh`'s soname assertion flips accordingly to "must be absent"; `got.c` self-name fallback switches to XOR obfuscation (volatile table + key to prevent constant folding); CMake turns off DT_SONAME (we never load by soname). Gate `tools/verify_v88_agent_signatures.sh` has a **negative control**: plant a token in a copy of the .so and the scanner must report FAIL. Still budgeted (`adh_agent_start`/`adh_agent_set_package` exports, Java bridge class names and dex filename, `adh.reporter.class`, prebuilt Dobby/LSPlant symbols, `libQBDI.so`, `libzygisk.so`) each state their stage 2 fix, numbers may only decrease.

### 26.1 Diagnostics Layer

- Detect whether the target has: hook conflicts, maps self-scan, ptrace occupation, seccomp limits, linker namespace limits, inline-hook prologue check, Zygisk/framework trace detection
- Give availability detection results for each hook backend
- Generate a diagnostic event when target behavior branches (crash on injection / takes a different branch)
- Generate a **compatibility report**: which capabilities are available, which are limited, which may trigger crashes

### 26.2 Resilience Layer (authorized environments, off by default)

- **early-inject**: complete loading and key hooks before the target arms anti-debug (works with W's Zygisk backend)
- **Coexist with target ptrace self-attach**: capture strategy when the target occupies `PTRACE_TRACEME`.
  ⚠️ **Current status**: **observation** is provided by continuously captured `system` category. Manager Hook config's "system detection" (policy `y`, off by default)
  only installs these hooks when enabled and after `capture_start`; when `sysModule` (comma-separated, max 8) is empty the Host runs
  `detect_modules` for that package to auto-select libraries, rewriting GOT by name for `ptrace` / `access` / `faccessat` / `__system_property_get` /
  `__system_property_read_callback`. Events carry return value, path or property value, and call-site `lr`.
  Host `detect_summary` collects them into anti-debug / root / signature / emulator / integrity lists (the Web shows plain-language summaries);
  `open`/`openat` count only when hitting `/proc/self/status|maps` or an su path. `detect_java` with `confirm:true`
  installs Java hooks for the family named by the caller (`File.exists` is not in the default family). **Neutralization** (faking the TRACEME
  return value) still has no control surface.
- **Minimal-intrusion mode**: enable only low-trace modules such as maps/dex/classloader/crypto, disable high-trace hooks
- **Hook self-check adversarial**: counter the target periodically verifying function prologue bytes and detecting GOT rewriting

> Implementation status (v4.37, verified on physical device `aa165071`): **the Zygisk-injected agent no longer appears by file path in target maps** — the companion process copies the agent into `memfd:jit-cache` and in **post-specialize (App domain)** the linker loads it from that fd (a memfd created in pre-specialize is rejected by the linker due to domain switching, measured on device); on failure it falls back to the module path and records it; scope determination now uses the **root companion process** to read `/data/adb/adh/scope.json` on its behalf (`scope <pkg>` protocol); injection decisions are written to `/data/adb/adh/zygisk_inject.log` (forwarded through the companion when the instance is in the App domain). On physical device `com.android.settings`: `libadh_agent.so` count in maps is 0, agent appears as three small `/memfd:jit-cache (deleted)` mappings, daemon side online with `entry=start`; acceptance script `tools/verify_v75_zygisk_memfd.sh` additionally requires "decision log has an injection decision + session must be newly created by this cold start (brand-new pid, `entry=start`, unique for the same pid) + self-proof inside the target (agent's own maps show private r-xp `/memfd:jit-cache (deleted)`, inode differs from ART's own jit-cache, first 4 bytes at offset 0 are `7f 45 4c 46`, `compat_probe.agentExecMappings>=1`)", avoiding "not injected" also satisfying "no libadh_agent in maps"; when prerequisites are missing the script only prints `SKIP` (not `RESULT:PASS`), and `verify_all.sh` records it as skip. Single-instance identity uses **GNU build ID** (PT_NOTE memory read) to determine "another copy of the same file", with PT_LOAD span only as fallback.

> Implementation status (v4.36, verified on physical device `aa165071`): pointer-slot backend covers **real object virtual calls** (object holds vptr, table in RELRO, `ldr vptr/ldr slot/blr`) and **writable function pointers** (callback variables): by default only read-only slots are changed; writable slots require `slotsWritable:true` (default install explicitly reports "writable slots were skipped", and the success path also returns `skippedWritable`); revert restores only slots "still equal to our thunk", slots rewritten by the target are kept and returned as `slotChangedByTarget`; verification asserts hit attribution for object virtual calls (hits grow when only that probe is called), changed slot is indeed the function address, the 24 bytes before/after the function are bit-identical, slot-by-slot restore, and thunk page disappearance.

> Implementation status (v4.35, verified on physical device `aa165071`): **pointer-slot (vtable/callback table/GOT) hook** — `native_hook mode=vtable` scans readable non-executable data segments for 8-byte slots equal to the target address, changes the slot without changing code: function entry, call sites, and instruction cache are untouched, so indirect calls (function pointer tables, same memory shape as C++ vtables; real object dispatch not separately verified) can be intercepted too. Per-slot `kind` is returned (only GLOB_DAT/JUMP_SLOT count as `got`; RELATIVE pointers in vtable count as `data`) along with owning module/mapping permission; physical-device assertions: "the 24 bytes directly read at the function address are bit-identical before/after install" + "indirect call hits" + "neighboring slots unchanged" + "hard unhook restores bit-for-bit and thunk page munmapped". **Known side effect (truthfully asserted in verification)**: changing a module's own GOT slot changes the resolution result of `&symbol` inside that module, so a target self-check can discover the redirection (the code itself is unchanged). By default only slots in read-only mappings are changed; writable slots only with `slotsWritable:true`; when rollback fails the thunk page is kept and `pageKept` is reported in status.

> Implementation status (v4.34, verified on physical device `aa165071`): **cross-module call-site interception**: `scope` selects the scan range (`module` default / `all` executable segments of all file mappings / a single module name), and each call site allocates its own near thunk page (cross-module call sites often exceed a single page's BL range); scanning is ordered "target module → /data app-owned modules → system libraries", 128 MB budget, `scanned`/`truncated` truthfully returned. Sandbox adds a cross-module fixture (plugin library calls target library); physical-device assertions: 3 sites/2 modules all hit, target entry audit still clean, bit-for-bit restore after hard unhook, and all thunk pages munmapped. After generating a thunk, self-check (pc-relative branch and literal) before allowing installation.

> Implementation status (v4.33, verified on physical device `aa165071`): **"can intercept even when the prologue is unchanged"** has landed: `native_hook mode=sites` does not modify the target function, only changes `B`/`BL` calls to it within the same module (including one layer of PLT/tail-call resolution) to our own near thunk (memfd page, resolved within ±128 MB, written back as `b`/`bl` per the original instruction form), so when the target self-checks the prologue it sees the **original bytes**. Verification asserts "interception really happens" (both b/bl forms hit, hits≥1, return value correct), "entry audit clean" (target's own 24-byte prologue comparison + entry first instruction does not jump outside + no anonymous executable pages), and after hard unhook independently reads back the two call sites' bytes == original values recorded by the agent, confirms thunk pages munmapped, and re-install in the same process still works. Boundary: covers only same-module direct calls (including one layer of PLT/tail-call stub); the call site's own bytes can be inspected; at most 8 call sites/hook; sites mode **does not support** skipOriginal/returnSet (return value bank depends on the target, fails loud directly).

> Implementation status (v4.32, verified on physical device `aa165071`): **hook self-check adversarial** half landed, and measurable. After enabling `stealth`, the inline hook backend no longer leaves "pathless executable pages": Dobby's trampoline arena is redirected to an ART-style `/memfd:jit-cache` mapping (Dobby's mmap goes through this module's GOT; the redirection window is thread-local; any failure falls back to real mmap and truthfully reports errno). Sandbox `Detection.antiHookProbe` (target scans maps itself + self-checks prologue) gives reconcilable numbers before/after enabling: `anonExec 2 → 0`. But **an overwritten entry prologue cannot be hidden** (the same audit still reports `prologueDiffers/entryBranchesOutside=true` under stealth, which v69 asserts) — to have "the prologue unchanged" one must switch to GOT/table-entry hooks or ART-layer Java hooks (LSPlant does not modify .text). Off by default; enabling requires Host `confirm:true`.

### 26.3 Boundaries

- **Adversary surface is fixed (2026-10-01)**: only targets "**in-process** string scanning + `anon r-x` scanning + thread names + loaded module names".
  Module names on the filesystem, Zygisk directory names, and package-name traces are **explicitly out of scope** — without defining the adversary surface this is an unbounded task.
- No promise to bypass all anti-debug/anti-injection
- No self-hiding by default
- Resilience capabilities are off by default and require explicit enablement in the session plus secondary confirmation
- Verification: sandbox `AntiDebugMockActivity` serves as a regression for the tool's own stability

---

## 27. T — Runtime Object Inspector (live object introspection)

**Goal**: runtime introspection of live Java objects in the current ART heap within authorized scope. Answer what Hook cannot: "what is inside currently live objects".

### 27.1 Capabilities

- Enumerate live instances by class name (`Java.choose` style)
- Read object fields: primitive types / String / arrays / `byte[]` / collection summary
- Generate `object_id` for an object, supporting further viewing and cross-event references
- In-heap search: String / `byte[]` / Map key-value hits (e.g. "String containing token")
- Call low-risk methods on a selected object (getter/toString/size/length)
- Show the object's owning ClassLoader / Dex / creation-thread leads
- Linked with Hook events: parameter objects in a hit event can be expanded into fields in one click

### 27.2 Safety Boundaries

- Read-only by default; method calls require explicit confirmation, and by default only side-effect-free calls are allowed
- No default recursive deep scan of the whole heap
- Limits: object count, field depth, string length, timeout

**Forensic value**: in crypto-obfuscated targets, keys/tokens/configs often exist in the heap as live objects; Hook cannot capture stationary state, while Object Inspector pulls them out directly.

---

## 28. U — Non-standard Runtime Identification and Extension Points

**Goal**: identify non-Java mainline runtimes; provide observation entry points first, without promising semantic recovery.

### 28.1 Phase One (identification only)

- Flutter: `libflutter.so`, Dart snapshot, resource layout; BoringSSL static-linking boundary
- Unity: `libil2cpp.so`, `global-metadata.dat`, mono runtime
- React Native / Hermes: Hermes bytecode, JS bundle, SoLoader
- Cronet / in-house TLS stack identification

### 28.2 Phase Two (observation entry points)

- Record module loading, key symbols, strings, network/crypto boundaries
- Allow users to dispatch dedicated hook/trace templates to identified runtimes

### 28.3 Boundaries

- No promise to recover high-level Dart/IL2CPP/Hermes semantics; the first version is not a Flutter/Unity reverse-engineering platform
- **Not in MVP**

---

## 30. W — Injection Backends and Packaging

**Goal**: decouple the high-risk variable "can it inject into a real target" from "is each feature module correct", covering root and non-root, and ensuring CI can verify continuously.

### 30.1 Injection Backends

| Backend | Environment | Description |
|------|------|------|
| **Zygisk module** | root (Magisk) | mainline, early-inject after zygote fork, paired with S resilience; with **ADH Manager** managing the scope allowlist (`/data/adb/adh/scope.json`) |
| **Simulated injection** | no root needed | sandbox loads the agent itself via `dlopen` (main dev/CI path) |
| ~~Frida Gadget~~ | — | **retired from the product surface** (2026-10-20); historical scripts may remain in the repo, not in UI / gates / release artifacts |

### 30.2 Packaging Deliverables

- `libadh_agent.so` (arm64-v8a mainline, device ABI)
- Zygisk module package (root edition) + ADH Manager APK (scope: which Apps to inject); also a combined package Magisk can install directly that auto-installs Manager
- Dual bootstrap entry points: `JNI_OnLoad`/constructor (loaded) and `adh_agent_start()` (actively called by the host, sole external entry), consistent behavior

### 30.3 Simulated Injection Loop (main CI path)

```text
sandbox-app starts → System.loadLibrary("adh_agent") → JNI_OnLoad; injector → adh_agent_start()
  → connect ADH Daemon → run all module assertions → then hit a real target
```

No root needed, deterministic, regressable. Physical-device injection is enabled only for integration/real operations.

### 30.4 Zygisk + Manager (device-side scope)

```text
ADH Manager (ordinary APK, no Root) → authenticated AIDL Binder
Root Device Daemon (module starts with boot) → read/write /data/adb/adh/scope.json (allowlist)
Zygisk module (id=adh) → preAppSpecialize read scope/open agent fd/set package → postAppSpecialize android_dlopen_ext → DLCLOSE companion
Agent listen abstract UDS (adh.runtime/adh.bulk) ← Device Daemon authenticated dial-in ← Host routed via authenticated Device channel (no TCP, no adb reverse business channel)
```

Deliverables: `injector/zygisk/dist/adh-zygisk.zip`, `device/manager` APK, and the combined versioned `injector/zygisk/dist/adh-bundle-vX.Y.Z.zip` that Magisk can install directly. The Gadget direct-load path has landed (see §30.5).

- The Zygisk `.so` must export the unmangled, default-visible C symbol `zygisk_module_entry`; with a root companion, `zygisk_companion_entry` is likewise required, and packaging must verify this automatically.
- The Agent must open `libadh_agent.so` in `preAppSpecialize` using `getModuleDir()` + `openat`; `postAppSpecialize` loads only via `android_dlopen_ext(ANDROID_DLEXT_USE_LIBRARY_FD)`, and calling `getModuleDir()` in the post phase is forbidden (Zygisk Next would deadlock).
- The companion must call `adh_agent_set_package()` before `adh_agent_start()` to pass the real package name; early inject must not report `zygote64` as the target package name.
- Scope read failure must fail-loud/no-inject; KernelSU applies the minimal rule `allow zygote adb_data_file` via `post-fs-data.sh`, Magisk uses module root `sepolicy.rule`.
- **Per-package Hook policy (rewritten per code, 2026-11-29)**: The optional `policy` section of `scope.json` still exists as data shape, but is **no longer install authority**. Actual current state (`injector/zygisk/jni/main.cpp`): the companion's `policy` verb branch still exists, but the instance side **does not send** a policy request — at specialize time it hardcodes all-zero family flags (`d=0,h=0,s=0,a=0,t=0,e=0,y=0`) passed to `adh_agent_set_policy()`, which early-plan then recomputes and overwrites before agent start (`agent/src/bootstrap/early_plan.cpp`); the complete policy comes from the Host or a validated staged cache — the Device side only delivers when validated cache, scope authority, binding, and UID all match (`device/daemon/.../HookPlanCache.kt`). Source comment verbatim: "legacy family fields remain reversible data, never install authority.". **The agent only holds the policy and does not install hooks itself**: GOT patching needs module names and the agent carries none (WS-B red line), and the policy is applied to the next caller-initiated install. Observation no longer needs a control lease: since v2.1.0, the dedicated observation interface reads capture snapshots without requesting or renewing a lease. The v15 `MIN_POLICY_VERSION` gate, `b` bypass section (v16), and `setHostEndpoint`/host.endpoint (v17) below no longer exist in current device code; related text is void.
- **SSL bypass on by default**: after an app is injected (already in scope), the agent allows Java-side certificate verification so an external proxy can see HTTPS. Call `Class.forName(name, true, loader)` before installing hooks. Android 12 and above hook neither `Class::SetStatus` nor `ClassLinker::RegisterNative` (hooking it on this Android 15 causes the target to SIGSEGV in `JNI_OnLoad` / `RegisterNatives`). Each handshake goes through `TrustManagerImpl.checkServerTrusted` / `getTrustedChainForServer` / `Platform.checkServerTrusted` (the overload returning a chain returns the peer certificate as a trusted chain; the void one is skipped), plus rewriting `SSLContext.init`, `TrustManagerFactory.getTrustManagers`, OkHttp `CertificatePinner.check`, and HostnameVerifier. Missing classes are skipped. Capture family `t`'s native `SSL_read` / `SSL_write` remains as before and is separate from this bypass.
- The companion should set `DLCLOSE_MODULE_LIBRARY` and unload its own mapping after post-specialize; the agent `.so` stays loaded to service the session.
- **Scope matches by package name and covers every process of that package**. What Zygisk gives the module is the **process name** (`nice_name`), with secondary processes shaped like `com.example.app:core`; the module must split out the package name, then ask the companion for `scope` / `policy` in the order "process name first, then package name" (narrower wins, so "only watch one process" still works), and hard-exclude must check both keys. The agent's reported `hello.package` is the package name and `hello.process` is the process name, so a multi-process App is grouped under one package in the daemon/panel while each session remains traceable to its process. **This is not optional**: when matching process names literally, ticking a package covers only its main process, while the target's network stack may live in a secondary process like `:core` — whether packet capture succeeds is decided by "which name you happened to write" (physical-device determination 2026-10-13, see below).
- Module author is fixed as `decrypthub.com`; the module description in the root manager shows only concise working status like "waiting for reboot / running / not loaded", and does not show internal paths, architecture notes, or development remarks.
- ADH Manager's device control capabilities are limited to injection scope, module status, system certificates, and terminating/restarting target app processes via the Device Daemon; the UI is Chinese by default, follows the system language when system language resources exist, and follows system light/dark theme. The home page retains running status, Web UI access URL, scope entry, and version info. Manager may directly probe the Host ADH Daemon `/health` to display and open a LAN-preferred Web UI address, but must not forward that request to the Device Daemon, and must not host an HTTP service or analysis logic on the device side. Target process start/stop/open must go through authenticated AIDL (`controlPackage`); current Device Daemon AIDL is v18 (v15 added per-package Hook policy, v16 once added the `b` bypass section, both through the same scope JSON; v17 added `setHostEndpoint`, writing the `ipv4:port` Manager already obtained from `/health` to `/data/adb/adh/host.endpoint`, with the Device Daemon itself not scanning the network; v18 has Manager import PEM/DER, with the Daemon only writing CA-flagged certificates to `/data/adb/adh/cacerts/<subject_hash_old>.N`, and `post-fs-data.sh` merges them into the system trust store before zygote starts, with no mount when nothing is imported. Restart must be confirmed by the user and executed by the Daemon). Old v7-v12 AccessibilityService, device power state, and restricted UI input methods have been removed from the current protocol. Manager must not call `am`/`su` itself. Do not terminate/restart Manager, the Device Daemon, `system_server`, System UI, or `android`.
- "Running" must come from the marker that Zygisk actually loaded the module in this boot, not merely from the module directory existing; the marker is written by the root companion, and old state is cleared at startup.
- Manager must not directly call `su` or access `/data/adb`. The module starts the Device Daemon with root `app_process`; Manager only reads status and scope through AIDL Binder; the daemon must verify calling UID, `com.adh.manager` package ownership, and the build-time pinned APK signing certificate.
- The Binder handoff entry accepts only UID 0 publication and checks the AIDL descriptor; Manager must distinguish four states: Device Daemon not connected, module not installed, module installed but not loaded, running. When the service is not connected it must not use an empty configuration to impersonate the real scope, nor display "module not installed".

### 30.5 Optional Injection Backends (Gadget / eCapture) — Experimental, Not in Release Artifacts

> **Scope closure (2026-10-01 decision)**: **the only official injection path is Zygisk** (CI uses simulated injection).
> Frida Gadget = **for development/debugging** (removed from release artifacts);
> eCapture = **experimental script**, and has been **removed from the `verify_all.sh` gate**. See `DEVELOPMENT_PLAN.md §6.10` for judgment details.

Neither optional backend (Gadget / eCapture) is a **default path**; both require explicit invocation. Default injection remains Zygisk (root) and simulated injection (CI). Both are existing mechanisms in the open-source ecosystem; ADH only borrows them to deliver agent/JS hooks or plaintext observation into the target, and does not move analysis and storage into the target process (the architecture red line is unchanged).

**Frida Gadget (landed and verified on physical device, 2026-09-15)**

- Official releases only: `tools/fetch_frida_gadget.sh <version|latest> [--abi arm64] [--list] [--print-url]`, cached in gitignored `agent/third_party/frida/<version>/<abi>/`; archive sha256 is fixed in `tools/frida_gadget_versions.json` (reproducible offline; switching versions only changes the argument).
- **Since Frida 17 the language bridge is no longer built into the Gadget runtime**: hooks like `Java.perform()` must be bundled first. `tools/compile_frida_script.sh` uses esbuild to bundle the hook and `frida-java-bridge` into one file (classic style auto-injects `globalThis.Java`; if already a module style, bundle as-is; already-bundled files pass through idempotently). **Do not use `frida-compile`**: its CLI depends on the native `frida` binding, which needs MSVC on Windows.
- `tools/load_frida_gadget.sh <hook.js> [...]`: official so → bundle on demand → place in `<pkg>/code_cache` (app uid + selinux ctx; config name must be `<soname>.config.so`, otherwise Gadget silently falls back to default listen) → `POST /api/agent/load_so` dlopen. **Gadget self-starts from its constructor; there is no entry symbol to call**, so `symbolFound` is informational only; then poll `/proc/<pid>/task` for the `frida-gadget` thread, optionally `--marker` to assert the script really ran (just "thread came up" does not mean the script works).
- `--watch` writes `on_change: reload`: editing `code_cache/adh_hook.js` hot-reloads without restarting the target process.
- Verification: `tools/verify_v30_fridagadget.sh` (physical device: official gadget → dlopen → bundled Java hook writes marker; SKIP when gadget or bundling dependencies are missing, since both are in the gitignored cache). Measured cost: so 25,220,848 B, target process +9 maps lines, +2 threads.

**eCapture (optional, root + eBPF, verified on physical device 2026-09-16)**

- Purpose: eBPF uprobe reads plaintext at the `SSL_write/SSL_read` boundary, **no certificate/proxy needed**, complementary to the agent's GOT hook (in the same request the agent GOT hook may have 0 hits while eCapture still captures request+response plaintext).
- Official releases only: `tools/fetch_ecapture.sh` (version fixed in `tools/ecapture_versions.json`, sha256 taken from the release-supplied `checksum-<ver>.txt`), cached in gitignored `agent/third_party/ecapture/<ver>/<abi>/`.
- Run: `tools/ecapture_capture.sh --package <pkg> | --pid N [--seconds N]`; always uses the verified text mode. `--preflight-only` outputs root/kernel/`CONFIG_BPF_SYSCALL`/`CONFIG_UPROBES`/BTF capabilities and gives a verdict; after running, conclude from `probe started successfully` in the output (on failure print the first error).
- Requirements: root + aarch64 kernel ≥ 5.5 + eBPF; **kernel BTF is not required** (measured on this machine's 5.10 / `CONFIG_DEBUG_INFO_BTF=n` the OpenSSL probe starts normally), so BTF is only a hint; the real capability signal is whether the probe starts.
- Verification: `tools/verify_v34_ecapture.sh` (physical device: official binary → preflight → start probe for sandbox → **drive one real HTTPS via MCP `net_capture`** → assert capture of `ADH_NET_MARKER_v1` request plaintext and `ADH_NET_RESPONSE_v1` response plaintext); SKIP with reason when the kernel does not support it.

**Control Surface (Injection Center)**
- Injection Center (landed 2026-09-15; does not enter user settings since 2026-11-21): host side `GET /api/backends` gives session classification and device-side backends; user settings only select algorithms. Verification `tools/verify_v33_backends.sh`.
- MCP surface (2026-09-16): the `backends` tool is *same-source* with REST (`daemon/src/backends.ts`); with a `session` parameter it determines the injection path really present in that process from the agent's own maps (`zygisk`/`frida_gadget`/`self_load`) — AI clients and the console see the same truth; verification merged into `tools/verify_v33_backends.sh`.
- Gadget in the console only does "command template + detection"; one-click dispatch still uses host tools (the daemon has no adb).
---


## 31. X — Phone UI Automation (Retired)

2026-09-23 product scope decision: remove ADH's built-in phone UI automation capability. The Host no longer provides AccessibilityService bridging, phone_* MCP tools, notification reading, phone power/volume/clipboard control, or automation recipes; Manager no longer declares or manages AccessibilityService / NotificationListenerService. When an AI Agent needs to operate a connected phone, it calls adb directly.

Retained scope: ADH Manager / Device Daemon continue to manage injection scope, module status, and target App process start/stop; adb remains the channel for AI and test scripts to operate the phone. Removing UI automation must not move HTTP/MCP/analysis to the device side.

---

*This document is the sole authoritative functional specification (modules A–X). See `DEVELOPMENT_PLAN.md` for development steps and schedule, and `PROGRESS.md` for cross-session progress.*
