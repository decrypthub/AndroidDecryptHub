# ADH (Android DecryptHub) — Development Plan

> **2026-11-29 status note**: This plan was written in the TCP/ADB-reverse era; transport descriptions such as “MCP Streamable HTTP + SSE”, “TCP 8761”, and “agent calls back to Host” are outdated—current facts: the agent only listens on an abstract UDS dialed into by the authenticated Device (`proto/PROTOCOL.md`); MCP is actually a single POST request-response, and AI clients use `adh mcp` stdio (REQUIREMENTS §18.1); the P3/P4 “not migrated / not implemented” lists have also been superseded by later work (see each of the P3/P4 documents' 2026-11-29 notes). This file is retained as a history of stage planning; facts are governed by `docs/architecture.md` and the notes in REQUIREMENTS.md.


> **2026-11-16 P4 implementation**: P3 device RPC now adds opt-in LAN TLS, trusted USB pairing, and persistent read/write/manage authorization and revocation; USB/LAN share device operations. After disconnection, the connection is explicitly restored and durably reconciled; nothing is replayed, and unknown is not cleared automatically; the workbench shows evidence and multiple unknown operations. See [P4_LAN_AUTH.md](P4_LAN_AUTH.md) for the migration matrix, first-time pairing, keys, and device constraints. Agent local routing, bulk, and the old ADB-only diagnostics/fs/helper are not migrated and are explicitly unsupported; the current analysis instance is not upgraded.

> **2026-11-16 P3 implementation**: Device-domain services, installation identity, capability queries, and USB/ADB RPC have been implemented in a separate worktree. Binder/RPC share the business logic and revision; Host device scope hooks into P1 control, and MCP/REST/public CLI share operations. See [P3_DEVICE_DOMAIN.md](P3_DEVICE_DOMAIN.md). P4 pairing/TLS, migration of old ADB-only capabilities, and agent local routing were not implemented; the original audit P3's on-device UDS/fd/SELinux prototype still awaits independent device verification, and the current field deployment is not upgraded.

> **2026-11-16 P2 implementation**: Completed the same workbench's standalone/field entry, task details/results/side effects, config drafts/concurrent conflict checks, task CAS and pause/resume, explicit takeover/handback, and unknown reconciliation. AI planning and execution continue to be led by the external Harness; the panel does not require prior takeover or a fixed recipe. See [P2_WORKBENCH.md](P2_WORKBENCH.md) for modules/boundaries; P3/P4 device domain and new transport were still not implemented, and the current analysis instance is not upgraded.

> **2026-11-16 P1 implementation**: Shared executor, durable tasks, state version/control epoch, human takeover, real timeout/cancel feedback, and minimal panel control entry have landed; see [P1_OPERATIONS.md](P1_OPERATIONS.md). P2 still needs the full task workbench/editing experience; P3/P4's stable device identity and new USB/LAN RPC, pairing/TLS are not yet implemented. This round does not replace the current running instance.

> **2026-11-16 P0 implementation record**: F01 scope-policy retention, F02 shared settings application, F04 non-destructive explicit recovery and independent cleanup have landed in Host source; see [P0 implementation and migration](P0_HOST_STATE.md). The current analysis field deployment is not upgraded; for subsequent human-takeover progress, refer to the P1 entry above.

> **Positioning**: **general-purpose Android runtime reverse-analysis tool** — practical capability against highly adversarial targets (anti-debugging/root/signature detection/obfuscation/encrypted transport).
> **Functional requirements**: see [`REQUIREMENTS.md`](REQUIREMENTS.md) (the single authoritative specification, modules A–W; this document only covers architecture and scheduling).
> **Cross-session progress**: see [`PROGRESS.md`](PROGRESS.md).
> **Follow-up direction set by the user on 2026-11-16**: AI autonomously plans analysis; the human desktop panel can view, edit, and take over; USB/LAN share device capabilities. See this plan's [code audit appendix](AI_FIRST_REFACTOR_AUDIT.md) for the current-state comparison, status/side effects, specific modules, and P0–P5 implementation order, and the [static inventory](AI_FIRST_CAPABILITY_INVENTORY.json) for per-item entry points. The appendix distinguishes current implementation from proposed design; older descriptions below such as “read-only panel” are migration baselines and do not mean this round has completed runtime changes. Entering the implementation stage syncs requirements and engineering rules, while still keeping the agent lightweight and analysis on the Host; this round does not change the current analysis field deployment.
> **Reference project**: [`REFERENCE_IOS.md`](REFERENCE_IOS.md) ([ios-decrypt-helper](https://github.com/taisuii/ios-decrypt-helper)).
> **In one sentence**: A native agent running inside the target process, together with the local daemon, Web UI, and MCP Server, provides runtime dex/so/memory dump, ART structure-level unpacking, Java/native hooking, plaintext-boundary crypto observation, live object introspection, anti-analysis behavior observation, function/instruction trace, and Capstone disassembly/search; multiple injection methods via Zygisk / Gadget.

---

## 0. Core principles (architecture red lines)

2026-10-24 integration addendum: Host `analysis_guide.ts` provides queryable workflow templates and MCP initialization instructions,
letting a remote Agent choose true-write/evidence-verification/bounded-tracing/blocker-diagnosis routes without reading the repository. The guide only returns metadata;
it does not run tools automatically and does not put analysis workflows into Agent/Device. Reachability acceptance goes through the actual `adh mcp` stdio proxy.

Same-day low-context usage addendum: `analysis_assist.ts` provides an assess mode for the same entry, interpreting the Host's currently retained state
and one bounded read-only query as stage/gaps/next steps. Judgment happens on the Host; no new Agent/Device analysis responsibility is added,
suggestions are not executed automatically, processes are not substituted or restarted, and this does not replace blind testing on unknown samples.

2026-10-24 addendum: modules E/I/V this round use the same layering: Agent collects bounded paged instructions and observation counts;
Host's `trace_store.ts` / `crypto_evidence.ts` handle persistence, query, parameter grouping, and analysis;
`runtime_diagnostics.ts` / `proc_identity.ts` handle read-only diagnostics and generation verification. Web stays read-only.
v123/v125/v126 were accepted with an independent ARM64 memfd self-loading host; v124 used a replayable new-random-parameter challenge.
Updating the actual Android installed package was rejected by automatic approval; passing on the native host must not be written up as an updated APK/real target.
This slice added bounded module instruction recording and Host queries; full memory tainting, automatic decoding of unknown VMs, and blind localization of parameter initialization still await independent acceptance.

2026-10-23 addendum (module E / WS-H): real write tracing can use the optional `root_watch`. The Host orchestrates an external root perf
collector; the helper only collects kernel events and is not placed in the Agent or Device Daemon/Manager. See
`tools/native/root_watch.c`, `tools/build_root_watch.sh`, `verify_v121_root_watch.sh` for source, build, and acceptance.
This slice completed w acceptance on the reference device; it does not change the decision that “full syscall interception is not done”, nor does it claim to have completed block-level full trace.
First obtain definite evidence from data watchpoints/GPR/kernel stack/primitive boundaries, then decide whether a larger trace is needed; incomplete virtual-stack replay
must not be treated as a complete recording of real execution. The JD case has already used this path to complete an independent b5/b6 computation with a private parameter configuration; parameter initialization remains to be continued.

```text
Target App process (libadh_agent.so):
  minimal intrusion, low memory, low blocking — hook / trace / dump / event capture / lightweight RPC

Standalone daemon (adhd):
  HTTP / WebSocket / MCP / database / index / task scheduling / disassembly cache / heavy analysis

Web UI (browser):
  read-only viewer — view records, search, view disassembly results. Issue tasks via MCP; do not configure hooks in the browser.
```

**Prohibited**: cramming HTTP services, WebSocket, MCP, databases, decompilation, Capstone, and QBDI all into the target App process.
Otherwise the target App is very prone to OOM, ANR, and crashes, and is easily interfered with by the target process's own logic.

**Three keys to project success**:

1. Agent is lightweight, stable, and controllable
2. Daemon handles the heavy lifting, indexing, Web, and MCP
3. All high-risk features support filtering, throttling, toggles, and replay

---

## 1. Overall architecture

```text
┌────────────────────────────────────────────┐
│              Web UI / Browser              │
│  read-only: records / search / disassembly │
└─────────────────────▲──────────────────────┘
                      │ HTTP / WebSocket
                      │ MCP (task submission goes here)
┌─────────────────────┴──────────────────────┐
│                 adhd daemon                │
│  - HTTP + WebSocket + MCP                  │
│  - sessions, index, unpacking, Capstone disasm
│  - native_look: one native observation becomes one result
└─────────────────────▲──────────────────────┘
                      │ UDS (adh.runtime/adh.bulk) via authenticated Device channel — TCP 8761 removed
┌─────────────────────┴──────────────────────┐
│       Target App process: libadh_agent.so  │
│  - hook / copy on hit / dump / light RPC   │
│  - no HTTP, database, or disassembly       │
└────────────────────────────────────────────┘
```

There is another layer on the phone side that is not in this data path: the Manager in `device/` manages injection scope and target process start/stop, and does not analyze.

§4 below still contains early sketches (in-process Capstone, configuring hooks in the browser, QBDI address-range tracing). Those are not the designs currently running. QBDI's current position is in §6.9.1 WS-H: optional, skip if it cannot start; real call sites use `native_hook`.

### 1.1 Three-layer responsibility boundaries

| Layer | Component | Does | Does not do |
|---|---|---|---|
| L1 | `libadh_agent.so` | hook, trace, dump, maps scanning, event push, execute RPC commands | HTTP/MCP, DB, index, smali generation, large disassembly caches |
| L2a | Host ADH Daemon (`adhd`, PC) | Web/MCP service, sessions, scheduling, storage, indexing, analysis, caching | inject into target process, directly read target memory |
| L2b | Device surface (`device/`) | Manager Compose + Device Daemon scope/module status/target process start/stop | analysis, HTTP, MCP, hook |
| L3 | Web UI | **Read-only viewer** (frozen 2026-10-01): observation, search, visualization | business logic, direct Agent connection, config writes, export |

### 1.2 External dependencies

| Library | Role | Deployment location |
|---|---|---|
| [Dobby](https://github.com/jmpews/Dobby) | arm64 native inline hook (by address; statically linked) | Agent (`tools/fetch_dobby.sh`, verified v2.2/v28) |
| [Capstone](https://github.com/capstone-engine/capstone) | disassembly engine | mainly Daemon; optional lightweight wrapper in Agent |
| [QBDI](https://github.com/QBDI/QBDI) | DBI framework, address-range instruction trace | Agent **optional** (loaded on demand; if it cannot start, treat as `SKIP:optional-dependency`) |
| ~~Frida Gadget~~ | **removed from product surface** (2026-10-20) | historical scripts may remain in `tools/`; not in UI / gate / release artifacts |
| Zygisk (Magisk) | root early-inject backend | injector (root) |
| MCP Streamable HTTP | standalone process HTTP POST/GET + SSE streaming | Daemon |

### 1.3 Service Layer unified entry

```text
Web UI → HTTP Controller ─┐
                          ├→ Service Layer → Agent RPC
MCP Client → MCP Adapter ─┘
```

HTTP API and MCP tools **do not duplicate business logic**; they share the same Service Layer.

---

## 2. Core modules

```text
ADH (Android DecryptHub)
├── 1. Agent injection layer — Zygisk (official path) / simulated injection (CI); Gadget is an experimental backend
├── 2. Dump Engine           — dex / so / memory / maps / magic scan / ART structure-level capture (L.6)
├── 3. Syscall / libc / File Monitor — Java + native file/system observation; svc site attribution (E.9)
├── 5. Native Trace Engine   — instruction-level trace (QBDI, optional backend) + function-level trace / trace_digest
├── 6. Disasm / Binary Analyzer — Capstone, symbol/xref/asm search; native crypto constant scan (H.4)
├── 7. Control Server / MCP Server — adhd daemon; self-observation/audit logs (P)
└── 8. Web UI + sandbox test App — observation console + automated verification

Adversarial and introspection special modules (cross-cutting the layers above):
├── S. Anti-interference capture (diagnosis + resilience)          T. Live object introspection
├── U. Non-standard runtime identification                     V. Anti-analysis behavior observation (debug/root/signature/emulator)
└── W. Injection backends (Zygisk official + simulated injection; Gadget experimental)
```

---

## 3. libadh_agent.so — Runtime Agent responsibilities

The so is not merely a hook library but an **execution-side Runtime Agent**. Data is ultimately stored in adhd and not accumulated inside the so.

```text
libadh_agent.so
├── bootstrap
│   ├── initialize logs
│   ├── initialize Unix socket → adhd
│   ├── get pid / uid / packageName
│   ├── get JavaVM
│   └── register submodules
│
├── runtime
│   ├── maps scanner
│   ├── module scanner
│   ├── classloader tracker
│   ├── thread registry
│   └── signal / crash guard
│
├── hooks
│   ├── libc / bionic hooks
│   ├── linker / dlopen monitor
│   ├── file I/O monitor
│   └── crypto API monitor
│
├── dump
│   ├── dex dump
│   ├── so dump
│   ├── memory region dump
│   ├── maps dump
│   └── string / magic scan
│
├── trace
│   ├── function trace
│   ├── basic block trace
│   ├── instruction trace (QBDI backend)
│   └── filtering / throttling / sampling
│
├── disasm (optional, lightweight)
│   ├── Capstone wrapper (single address/small range; results sent out immediately)
│   └── no large-scale caching
│
└── rpc
    ├── command receiver
    ├── event sender
    ├── ring buffer writer
    └── binary payload channel (large files go via shm fd)
```

---

## 4. Detailed module design

### 4.1 Dump Engine

#### MemoryRegion abstraction

```text
MemoryRegion {
  start, end, perms, offset, dev, inode, pathname
  type: heap | stack | anon | dex | oat | vdex | so | apk | ashmem | dalvik
  tags: string[]
}
```

**HTTP API (exposed via adhd)**:

```text
GET  /api/process/maps
POST /api/memory/read
POST /api/memory/dump
POST /api/memory/search
POST /api/memory/scan_magic
```

**Magic scan**: `dex\n03[5-9]`, `cdex`, `ELF`, `PK\x03\x04`, `oat`, `vdex`

#### Dex Dump sources

```text
1. dex inside base.apk / split.apk
2. DexClassLoader external dex/jar/apk
3. InMemoryDexClassLoader ByteBuffer
4. maps memory magic scan
5. locate ART DexFile associated structures
```

**Post-dump pipeline (executed in adhd)**:

```text
dump dex → sha256 deduplication → header/checksum repair (optional)
         → parse string/type/method/class/code_item
         → build search index → searchable in Web UI
```

#### SO Dump

| Type | Strategy |
|---|---|
| File-backed | maps pathname exists → copy directly |
| Memory/reconstructed | Reconstruct r-x/r--/rw- segments by ELF segment |

**Metadata output**: module name, base, load bias, segments, symbols, imports/exports, strings, executable segment hash

#### Unpacking support boundaries

| Shell type | Capability | Commitment |
|---|---|---|
| Gen-1 whole-app hardening | maps scan, classloader monitoring, dex dump, header repair | ✅ complete runtime dex capture |
| Gen-2 extraction shell | dump after class loading, dump after method first execution, code_item before/after comparison | ⚠️ partial method body recovery |
| VMP shell | VM dispatch trace, I/O recording, opcode handler identification | ❌ does not guarantee Java recovery |

Product wording: **supports runtime dex capture, memory dex dump, method body recovery assistance, extraction shell analysis assistance** — do not write “universal unpacking”.

---

### 4.2 Syscall / libc / File Monitor

#### Java layer

In v1 the Java side keeps only the accepted JCE crypto observation; all file and system observation goes through the Native layer.

#### Native layer

```text
open/openat, read/write, pread/pwrite, close
fopen/fread/fwrite/fclose
access/stat/lstat/fstat
mmap/munmap/mprotect
dlopen/android_dlopen_ext, dlsym
connect/send/recv
SSL_read/SSL_write (optional)
```

**Hook Backend abstraction** (PLT hook cannot cover direct syscalls):

```text
HookBackend
├── plt/got hook
├── inline hook
├── linker namespace aware symbol lookup
├── dlsym/dlopen monitor
├── syscall trace (optional)
└── QBDI instrumentation
```

Web UI **must annotate the event source**: `Java API` / `libc` / `syscall/DBI` / `direct syscall may be missed`

---

### 4.3 D — removed

This module is not in the v1 product surface; the historical design is kept only in `docs/archive/`, with no code, Web UI, MCP, or tool entry.

---

### 4.4 Native Trace Engine (QBDI)

**Filter dimensions** (mandatory):

```text
scope: module | address range | function | thread | duration | hit count | condition
event: call | ret | basic block | instruction | mem read/write | register snapshot
```

| Mode | Positioning |
|---|---|
| Default | function-level trace |
| Advanced | basic block trace |
| High-end | address-range instruction trace |
| **Never default** | whole-process instruction trace |

```text
TraceEvent {
  timestamp, pid, tid, module, pc, symbol, event_type
  asm?, regs?, mem_access?, call_depth, correlation_id
}
```

Web UI: function call tree, thread timeline, basic block graph, instruction list, register changes, memory read/write hotspots

---

### 4.5 Disasm / Binary Analyzer (Capstone, mostly in adhd)

```text
BinaryAnalyzer
├── module list, executable regions
├── symbol table, dynamic symbols
├── imports / exports / strings
├── xrefs, branch targets, call targets
├── function candidates
└── search index (string / symbol / asm mnemonic / immediate / call target)
```

**Address model**:

```text
Runtime Address = module_base + offset
File Offset     = ELF segment mapping
Display         = libcrypto.so + 0x345678  (better than a bare absolute address)
```

---

### 4.6 Control Server / MCP Server (adhd)

**MCP Tools draft**:

```text
process.list / attach / detach
memory.maps / read / search / dump
dex.list / dump / search_string / search_method / disassemble_method / xref
java.hook / unhook / trace_method / crypto_watch
native.modules / symbols / disasm / trace_function / trace_range
file.watch / syscall.watch
dump.list / download
trace.start / stop / query
```

MCP Server is **only placed in adhd**, not in the target process so.

---

### 4.7 Web UI — real-time observation console

> ⚠️ **Frozen as a read-only viewer (2026-10-01 decision)**: it overlaps with the MCP/HTTP surface, and all recent work goes through MCP.
> The page table below still accurately describes **viewing capabilities**; any new "configure/write/export in the browser" work is not done,
> unless an explicit "must be done in the browser" scenario appears (in which case revise this section before acting).

| Page | Function |
|---|---|
| Dashboard | target process, PID/UID/package, dex/so count, hook count, trace status, dump count |
| Dex Browser | dex list, class/method/string/API search, xref, smali/pseudo-Java |
| Native Browser | module, symbols, imports/exports, strings, disasm, xref, trace button |
| Hook Center | Java/native hook, crypto/file/device templates |
| Trace Viewer | call tree, timeline, instruction list, register, thread filter |
| Dump Center | dex/so/region dump, download, automatic index status |
| MCP Center | tool list, schema, recent calls, auth token |

**LAN security (mandatory)**:

```text
Default listen on 127.0.0.1
User manually enables LAN → token required
Optional: one-time access code, IP allowlist
Dangerous operations require second confirmation (dump all memory, start instruction trace, etc.)
```

---

### 4.8 Sandbox test App (sandbox-test-app)

Every module must have an automatically verifiable scenario with **deterministic input → deterministic output**.

```text
sandbox-test-app/
├── JavaCryptoActivity      — MD5, SHA-256, HMAC, AES/CBC, RSA
├── FileIOActivity          — FileStream, SharedPreferences, SQLite
├── DynamicDexActivity      — DexClassLoader, PathClassLoader, InMemoryDexClassLoader
├── NativeActivity          — dlopen, dlsym, native AES, file R/W, call chain
├── AntiDumpMockActivity    — mmap dex-like buffer, fake header, runtime restore mock
└── TraceActivity           — hot loop, branch, nested calls, mem R/W
```

Verification criteria: every hook is automatically assertable, every dump is hash-verifiable, every trace is replayable.

---

## 5. Core data models

### 5.1 Dex identity

```text
DexIdentity {
  sha256: bytes[32]
  source: BASE_APK | SPLIT | DEX_CLASS_LOADER | IN_MEMORY | MEMORY_SCAN
  class_loader_id: u64
  load_path: Option<String>
  captured_at: timestamp
  size: u64
  pid: u32
}
```

### 5.2 Index cache (inside adhd, on demand)

```text
dex_sha256 + method_idx  -> smali
dex_sha256 + method_idx  -> pseudo_java
dex_sha256 + string_idx  -> used_by_methods[]
dex_sha256 + method_idx  -> callers[] / callees[]
module + offset          -> capstone_asm_cache
```

### 5.3 Agent event stream

```text
Event {
  type: CLASS_LOADER | DEX_LOADED | JAVA_HOOK | CRYPTO | FILE_IO | NATIVE_IO
      | JNI | MEMORY_DUMP | MAPS | TRACE | DLOPEN
  pid, tid, timestamp_ns, stack_trace[]
  source: JAVA | LIBC | SYSCALL | DBI
  payload: oneof { ... }
}
```

### 5.4 Ring Buffer

- Agent: mmap ring 4–16 MB, overwrite when full
- adhd: dedicated thread drain → SQLite / file / WebSocket push
- High-throughput events carry filters by default; full trace requires explicit enablement and second confirmation

---

## 6. Project directory layout

```text
android-decrpthub/          # repository name; product name ADH (Android DecryptHub)
├── agent/                  # libadh_agent.so
│   ├── CMakeLists.txt
│   ├── src/
│   │   ├── bootstrap/       # dual entry: JNI_OnLoad + adh_agent_start()
│   │   ├── rpc/
│   │   ├── hooks/          # java / native / libc
│   │   ├── dump/           # + art_dexfile/ (L.6 structure-level capture)
│   │   ├── trace/          # qbdi backend
│   │   ├── disasm/         # lightweight capstone wrapper
│   │   ├── maps/
│   │   ├── object/         # T live object introspection
│   │   ├── detect/         # V anti-analysis behavior observation
│   │   ├── resilience/     # S anti-interference (diagnosis + resilience)
│   │   └── common/
│   └── third_party/        # capstone, qbdi (git submodule)
│
├── injector/               # W injection backends (Magisk / device-side packaging)
│   ├── zygisk/             # Magisk Zygisk early-inject + dist/adh-zygisk.zip / adh-bundle-vX.Y.Z.zip
│   ├── manager/            # DEPRECATED stub, see device/manager
│   └── ptrace/             # manual injector (deferred)
│
├── device/                 # device-side multi-module (independent of Host daemon)
│   ├── core/               # ScopeConfig / AdhPaths / ScopeJson + AIDL contract
│   ├── daemon/             # root app_process Device Daemon (scope/module status/target process start/stop)
│   └── manager/            # normal Compose Manager (Binder scope and process control + Host Web UI address probing, no su)
│
├── daemon/                 # Host ADH Daemon (npm adhd)
│   ├── src/
│   │   ├── http/
│   │   ├── mcp/
│   │   ├── rpc/            # agent connection management
│   │   ├── storage/        # sqlite / rocksdb / dump files
│   │   ├── dex_indexer/
│   │   ├── trace_store/
│   │   ├── disasm/         # capstone + cache
│   │   └── services/       # shared service layer
│   └── config/
│
├── web/                    # Web UI (React/Vue/Svelte)
│   ├── src/pages/
│   ├── src/components/
│   ├── src/api/
│   └── package.json
│
├── sandbox-app/            # all-module verifiable host + simulated injection self-load
│   ├── app/                # contains AntiDebug/Packer/NativeCryptoStripped/ObfuscatedFlow/HeapObject/Detection Activity
│   ├── native-lib/
│   └── dynamic-dex-sample/
│
├── proto/                  # Agent ↔ adhd protocol
├── tools/
│   ├── pack_agent.py
│   ├── symbol_parser.py
│   ├── dex_repair.py
│   └── trace_convert.py
│
├── docs/
│   ├── DEVELOPMENT_PLAN.md
│   ├── architecture.md
│   ├── rpc.md
│   ├── mcp-tools.md
│   ├── dump-engine.md
│   ├── trace-engine.md
│   └── threat-model.md
│
└── tests/
    ├── unit/
    ├── integration/
    └── device/
```

---

## 6.9 v2.0+ hardening and refactoring master plan (**current authoritative route, highest priority**)

> v0.1–v1.0 (§7 below) are all implemented and verified item by item (`verify_all` 35/35, device + host).
> That round proved "every capability path can run"; this round (v2.0+) addresses the 14 points of sharp review criticism, taking every path
> **from "can demo" to "does not lie under adversarial conditions, concurrency, no samples, and no sandbox coupling"**. The old route is archived in §7 and is no longer the current working surface.

### 6.9.0 General principles (cross-cutting, review gate)

1. **Do not couple just to pass tests**: the agent **must not** contain any `com.adh.sandbox.*` constant and **must not** hardcode
   target module names like `libjavacrypto.so`. All hook / trigger targets come from adhd command arguments.
   The sandbox is downgraded to a "real target driven by verify scripts from **outside the process** (UI / `am broadcast` / `am instrument`)",
   with **zero knowledge in the agent**. `grep com.adh.sandbox agent/` = 0 is a CI hard gate.
2. **Do not make up fallbacks (fail-loud)**: symbol not found, hook cannot be installed, buffer overflow, method body with `try` cannot be decoded,
   cdex/041 cannot be split—all **explicitly report errors** and report reason/counts to the UI; **never** return `ok:true replaced:0`
   or an inflated recovery rate. Delete all optimistic hardcoded flags (such as `minimalModeAvailable:true`,
   `dlopenSystemLibsBlocked:"true"` constants).
3. **Red lines stay fixed**: heavy analysis (Capstone / index DB / IR) stays in adhd; Java hook / inline hook / capture
   count as "execution" and stay in the agent. See §0 architecture red lines.

### 6.9.1 Workstreams (WS-A … WS-K)

| WS | Name | Core defect → rework | Owning layer |
|----|------|----------------|--------|
| **A** | Hook engine second leg | Only GOT hook; statically linked/self-implemented TLS and other paths cannot be caught → `GOT / INLINE` dual backends; native inline uses statically linked Dobby to patch function entry by address. **fail-loud distinction**: symbol unresolved / backend rejected / trigger failed. GOT and Dobby inline are the current native main line. | Agent |
| **B** | Completely remove sandbox coupling ✅ **Completed (2026-10-01)** | The 9 one-shot trigger commands (`crypto_hook_test` / `net_hook_test` / `file_hook_test` / `flow_watch` / `detect_watch` / `trace_run` / `inline_crypto_test` / `crypto_probe` / `jni_probe`) were actually deleted from the agent. Their real coupling was not class names (those came from the daemon) but **hardcoding the trigger contract as `run()`** — the half the grep gate could not see; 3 of them also hardcoded `libjavacrypto.so`. The capabilities are now provided by real primitives: continuous capture `capture_start`/`capture_stop` (four classes: crypto/net/file/system; module name given by the caller) + MCP `java_call` (`{class,method,params,args}` all from the command) + `native_hook` (got/inline/sites/vtable) + `got_enum`/`compat_probe`; network↔crypto correlation moved to the daemon (`daemon/src/flow.ts`, pure functions + unit tests). The daemon-side `SANDBOX` constant was removed too, so **the `com.adh.sandbox` constant count on both sides is 0**. | Agent + Daemon |
| **C** | Capture pipeline: ring buffer | Fixed-size `g_caps[64]/g_jcaps[96]` **silently drop** when full (the third offender `g_trace[256]` disappeared with the 2026-10-01 deletion of `trace_run`, see WS-B) → MPSC ring buffer + drain thread continuously pushing to adhd for persistence; bounded blocking backpressure; overflow **honestly reports** `dropped` count + first/last drop timestamps, UI in red; `dropped>0` → `/api/captures` and export reports carry `complete:false`. **Semantics (fixed 2026-10-01)**: `seq/dropped` are agent process-level cumulative counts, and `emitted` is this daemon session's cumulative count; the two cannot be subtracted directly—health reports against the **session baseline** (raw values remain in `baseline`), and the residual is split into `agentLost` (agent identity broken) and `daemonLost` (drain response lost); what `verify_v22` asserts is exactly this identity within the session window. | Agent + Daemon |
| **D** | Protocol rewrite: length-framed | NDJSON + `strstr("\"key\":\"")` extraction + 8192 single-line command limit → frame `[u32 len][u8 type][payload]`; control frame payload remains JSON; remove the 8192 limit and oversized-command dropping; large dumps use fragmented frames or memfd/ashmem shared memory. **fail-loud**: invalid frame length / unknown type → close the connection and report. `proto/PROTOCOL.md` rewritten in sync. | Agent + Daemon |
| **E** | Unpacking: gen-2 + try/catch + cdex/041 + map_list | Only backfill-type; `tries!=0` methods are **silently skipped** (inflated recovery rate); cdex/041 not done; rebuild does not create map_list → fully parse `code_item` (`tries[]`/`encoded_catch_handler_list`), explicitly mark undecodable ones `unresolvable` and include them in the denominator; cdex→standard dex (de-share shared regions + rewrite offsets); DEX 041 container logic split; rebuild truly reconstructs `map_list`; gen-2 backend uses the WS-A hook to capture the complete CodeItem at the moment the method body is decrypted. **fail-loud**: cannot locate the shared region → report `format unsupported:<reason>`, do not truncate and pretend success. **cdex/041 is decided not to be scheduled (2026-10-01)**: no real samples, remain sample-driven—start a project only when a sample arrives, do not fake progress. | Daemon (+ Agent gen-2 hook) |
| **F** | Analysis layer: persistent index + deep parsing + IR | Full reparse per request + linear filter; only parses to method/class; xref only links direct calls → SQLite persistent inverted index (string→use sites / field→read/write sites / method→callers); deep parsing of proto/parameters/debug_info; **reflection resolution** (`const-string + Class.forName/getMethod/invoke` static backfill); virtual/interface calls resolve candidate implementation sets via class hierarchy; `analysis/ir.ts` structured instruction IR. **fail-loud**: index inconsistent with dex sha/size → force rebuild + alert. | Daemon |
| **G** | Native dynamic analysis: Capstone + memory-image disassembly | Only shells out to `llvm-objdump`; raw/stripped .so without sections cannot be disassembled → adhd introduces Capstone to disassemble directly at load addresses (no sections/symbols needed); combines with WS-F for native function boundary identification (prologue scanning). | Daemon |
| **H** | QBDI generalization: with arguments + real call sites (**downgraded to optional backend, 2026-10-01**) | `adh_qbdi_trace` could only trace the argument-less, spuriously called `adh_trace_target` (test stub) → two modes: in-place instrumentation + replay; target address/symbol from the command. **fail-loud**: needs parameters but no spec given → reject. **But**: QBDI requires packing a 6.5 MB `.so` into the APK, and on this ROM `qbdi_addCodeCB` returns 0 — so the agent only reports the real error code of `initVM/addCodeCB` honestly, scripts treat it as `SKIP:optional-dependency`, and **no more ROM compatibility work is invested**; the instrumentation need at real call sites is taken over by `native_hook` (`mode=got\|inline\|sites` + `backtrace:true`). | Agent |
| **I** | Correlation: deterministic data flow | crypto↔network relied on "same thread + 33ms window", which mismatches under concurrency → EVP/SSL hook records buffer pointer + length + content hash; when `SSL_write`'s buf equals/contains some EVP-output ciphertext (by content hash), the correlation is **deterministic**; the time window is only a fallback. | Daemon (data) + Agent (capture fields) |
| **J** | Anti-detection: dynamic surface extension (authorized, off by default; first verifiable slice: `compat_probe` outputs injection footprint baseline/current delta; release agent stripped + three-entry export convergence; basic injection/GOT hook adds no anonymous executable segments, Dobby/QBDI are known anonymous `x` producers; on-device Sentry 3/3 cold-start agent online, companion maps=0, Sentry Maps/Memory detection clean) | Only hooks its own mock `libadhdetect`, only neutralizes TRACEME → inline hook the target's own native so internal detection calls + svc hotspot observation; Java backend hooks `PackageManager.getPackageInfo(signature)` / root path `File.exists`; neutralization expands from single TRACEME to a configurable policy set, **all off by default; dangerous neutralization requires explicit adhd confirmation**. ⚠️ Current state (2026-10-01): the original `detect_watch` was the **only** switch for TRACEME neutralization, and it was deleted with WS-B, so neutralization currently has **no control surface**; restoring it requires explicitly designing a default-off opt-in (do not casually wire it back; see `CLAUDE.md` boundaries). | Agent |
| **K** | Architecture split (**multi-architecture decided not to be done, 2026-10-01**) | Lands with each slice: agent split into `hook/ capture/ dex/ trigger/ inspect/`, with `agent_main.c` keeping only bootstrap + dispatch; daemon split into `routes/ ws/ mcp/ db/ analysis/ dex/ native/`; adhd registry supports multiple agents per package (`:remote` routing). **Product boundary = `arm64-v8a` only**: neither armeabi-v7a nor x86_64; the only condition for reconsidering is the appearance of a **real 32-bit target** that must be supported (emulator x86_64 does not count; see `HANDOVER §1.3`). | All layers |
| **L** | Making verification real | All 79 device acceptance checks **ran on the sandbox `System.loadLibrary` self-load path**—that path **structurally cannot** produce a memfd-loaded agent, nor encounter a target that denies `/proc/self/mem`. As a result, `art_dexfiles`/`java_hook`/`trigger` and the entire memory-read chain **died as a group on the physical device while the gate stayed all green** (2026-09-26 Xuexitong field work, see `CASE_STUDIES.md` case 1). Rework: ① acceptance on the injection path must assert **Java/ART capabilities**, not just "injection succeeded"; ② the memory-read fallback must **cover all read commands** (forced direct-read switch), because "the target rejects that fd" cannot be manufactured on demand. **fail-loud reverse requirement**: do not add a test that **can never fail** just to look thorough (the sandbox's `prctl(PR_SET_DUMPABLE,0)` does not block self-read on this ROM, so building one is just decoration). | Tools + Agent |

### 6.9.2 v2.0+ version schedule (each slice has independent pass/fail; no sample = PENDING, no faking)

| Version | Contents | Acceptance signal (pass/fail) |
|------|------|----------------------|
| **v2.0** | WS-D protocol rewrite + WS-C ring buffer/persistence/honest reporting | dump of a 16MB region matches sha256 byte-for-byte; oversized commands parsed completely; high-frequency driving 1000/s×10s reports `produced` + `dropped` honestly (the old implementation silently dropped ~9900 while showing success) |
| **v2.1** | WS-B decoupling ✅ completed (2026-10-01) | Gate adds three checks: `grep -rn 'com\.adh\.sandbox' agent/src daemon/src` = 0 (**both sides** checked; previously only agent); branches for the 9 one-shot trigger commands do not exist in the agent; the MCP surface no longer has tools relying on a hardcoded trigger contract |
| **v2.2** | WS-A native inline backend (Dobby by-address) | the sandbox's statically linked BoringSSL ABI-shaped native crypto direct call (no GOT slot) is caught by the function-entry hook; two consecutive calls in the same process both hit and the original trampoline returns the correct result |
| **v2.3** | WS-F persistent index + deep parsing + reflection | after building a SQLite index for multiple dexes, string/field/method→callers < 250ms; repeated SHA hits cache; a `Class.forName` reflection chain is statically connected and queryable via REST/MCP |
| **v2.4** | WS-E gen-2 unpacking + try/catch (cdex/041 **not scheduled**, 2026-10-01) | methods with `try` rebuild byte-for-byte identically (completed, see v95/v96); cdex→standard dex **awaits real samples**: start a project once a sample arrives, do not fake it |
| **v2.5** | WS-G Capstone + WS-H (QBDI downgraded to optional backend) | a stripped memory-image .so disassembles into the correct instruction sequence; when QBDI cannot start, scripts report `SKIP:optional-dependency` and give the real error code of `initVM/addCodeCB`, instead of counting ROM incompatibility as a product failure |
| **v2.6** | WS-I deterministic correlation + WS-J anti-detection dynamic surface | 8 concurrent order flows correlated with zero mismatches; both svc direct calls + Java signature verification detections are observed; `compat_probe` footprint is readable and the basic injection/GOT path's `anonExec` delta does not grow |
| Cross-cutting | WS-K **architecture split** lands with each slice (multi-architecture not done); `docs/*` synchronized (one plan) | — |

**Dependencies**: Capstone / QBDI are not in git; fetch via `tools/fetch_*.sh` (following the QBDI pattern); `third_party/` is gitignored.

### 6.9.3 "No made-up fallbacks" checklist (review gate; check item by item before each slice passes)

- [ ] Hook cannot be installed → return the specific reason; **forbidden**: `ok:true replaced:0`
- [ ] Buffer overflow → report `dropped` + `complete:false`; **forbidden**: silent drop
- [ ] Method with `try` → parse or explicitly mark `unresolvable`; **forbidden**: skip
- [ ] cdex/041 cannot be decoded → report `unsupported+reason`; **forbidden**: truncate and pretend success
- [ ] Missing symbol/parameters → refuse to execute; **forbidden**: force-run with 0/guesses
- [ ] Stale index → rebuild + alert; **forbidden**: return old results
- [ ] Delete all optimistic hardcoded constant flags
- [ ] `com.adh.sandbox` constants in `agent/` and `daemon/src/` = 0; target module names such as `libjavacrypto` are not hardcoded (do not put target module names in comments either, otherwise this assertion can only rely on human reading)
- [ ] Trigger contract is not hardcoded: the agent must not assume the target has a method name like `run()`; `{class,method,params,args}` all come from the command

---

### 6.9.4 v1 hardening scope

v1 hardens only the accepted capabilities in `docs/FEATURE_STATUS.md §2`: capture backpressure, GOT relocation verification, trace fd caching, Capstone memory disassembly, capture packet assembly, and removing sandbox hardcoding from the frontend. Unaccepted algorithm families, injection modes, or half-finished capabilities no longer enter the v1 schedule.

## 6.10 Optional injection backends (Gadget / eCapture, not default)

> Relationship to §6.9: §6.9 is the main line of "making existing capabilities solid"; this section only extends **loading mechanisms**, adds no analysis capabilities, and does not take v2.x version numbers.
> See `REQUIREMENTS.md §30.5` for judging and acceptance details.

**Scope closure (2026-10-01 decision)**: **the only official injection path is Zygisk**; both of the following are downgraded and do not enter release artifacts:

| Backend | New positioning | Conditions for reconsideration |
|---|---|---|
| ~~Frida Gadget~~ | **removed from product surface** | no longer an injection backend; do not restore Web/MCP entries |
| eCapture | **experimental script**, does not appear in release artifacts, and **removed from the `verify_all.sh` gate** (coverage is provided by the built-in TLS/syscall observation) | need kernel-level observation from outside the target process |

- **Frida Gadget (removed from product surface, 2026-10-20)**: historical scripts may remain in `tools/` (`fetch` / `compile` / `load` / `verify_v30`); no longer in Web, MCP `backends`, `verify_all`, or release artifacts.
- **Injection center (landed 2026-09-15; Gadget removed 2026-10-20; removed from human-facing settings 2026-11-21)**: `GET /api/backends` still provides session and Zygisk pointers. Human-facing settings keep only the six algorithm checkboxes (`tools/verify_v33_backends.sh`).
- **eCapture (optional, root + eBPF, on-device verified 2026-09-16)**: `tools/fetch_ecapture.sh` (official release, pinned version, sha256 taken from the official checksum file) / `tools/ecapture_capture.sh` (`--preflight-only` gives root/kernel/BPF/BTF verdicts; after running, concludes based on `probe started successfully`) / `tools/verify_v34_ecapture.sh` (MCP drives real HTTPS and asserts that eCapture captures request and response plaintext). Requirements: root + aarch64 kernel ≥5.5 + eBPF; **BTF is not required** (measured working on this machine's 5.10 / BTF=n), so it is only informational.
- Red line: **paths other than Zygisk are enabled only when explicitly invoked** (default injection path unchanged); the target process must not carry HTTP/DB/analysis; do not vendor upstream GPL code.

### 6.11 Phone UI automation (Module X, retired)

Removed by product-scope decision on 2026-09-23: Host AccessibilityService bridge and phone_* MCP tools, Manager accessibility/notification services, notification reading, and phone control APIs are no longer maintained or included in acceptance. AI Agents use adb directly to operate the phone. Device Manager / Daemon still retain injection scope, module status, and target App process management.

Historical implementation and acceptance records remain in `docs/PROGRESS.md` and do not constitute current release capabilities or roadmap.

---

## 7. Version roadmap (v0.1–v1.0, **completed and archived** — see §6.9 for the current route)

> **Archive note**: all of the following v0.1–v1.0 are implemented and verified item by item (`verify_all` 35/35). Retained as history and capability list;
> the current working surface is the v2.0+ hardening/refactoring in §6.9. Advance new capabilities within the §6.9 schedule; do not continue them here.

Iterate by version; do not write everything at once.

> The roadmap is ordered by **forensic success value**: plaintext-boundary observation + ART extraction + anti-interference survival + network correlation form the core loop; QBDI instruction trace is an advanced extra, placed later.

### v0.1 — Agent + adhd + Web skeleton + simulated injection + self-audit

```text
- libadh_agent.so dual entry (injected / actively loaded via host dlopen)
- package / pid / uid acquisition; Unix socket connection to adhd
- /proc/self/maps enumeration + module list
- crash guard + self-audit log (P) skeleton (target stream/AUDIT stream separation)
- simulated injection (W): sandbox-app dlopen loads the agent, establishing a verifiable loop
- minimal adhd HTTP + Web Dashboard showing the process online
```

### v0.2 — Dump Engine

```text
- maps region dump; ELF region dump + so reconstruction
- dex magic scan + dex dump; dump file management + Web download
- DexIdentity deduplication
```

### v0.3 — ART structure-level Dex capture (early)

```text
- ClassLinker/DexCache traversal, Class↔DexFile relationship
- DexFile begin/size dump; cross-check with magic scan
- per-API-level resolver (SDK 36 first); structure probe report
- Dex recovery status markers
```

### v0.4 — Crypto plaintext-boundary observation

```text
- Crypto templates (Cipher/MessageDigest/Mac/Base64); get key/iv/plaintext at the plaintext boundary
- Algorithm Session panel; streaming packet assembly
- file/system monitoring basics (Java File API + libc open/read/write + dlopen/dlsym, source annotation)
```

### v0.5 — Anti-interference capture (S) + anti-analysis behavior observation (V)

```text
- S diagnosis layer: hook backend availability, maps self-scan/ptrace/seccomp probing, compatibility report
- S resilience layer: early-inject, minimal-intrusion mode, hook self-check countermeasures (off by default)
- V: debugging/root/signature/emulator/integrity detection observation + list of detection methods + behavior divergence annotation
- Verification: AntiDebugMock / DetectionActivity / PackerMock
```

### v0.6 — Runtime Object Inspector (T) (ahead of QBDI)

```text
- Enumerate live instances by class; field reading; object_id
- In-heap String/byte[]/Map search; low-risk getter calls
- Expand objects linked with Hook events; Object Inspector page
```

### v0.7 — Network monitoring + network↔crypto correlation (forensic loop)

```text
- Java network (HttpURLConnection/OkHttp/Retrofit/WebView) request-response pairing
- native SSL_read/SSL_write plaintext
- correlate_request: network ↔ crypto time-window + thread correlation
- ObfuscatedFlow end-to-end acceptance
```

### v0.8 — Dex index search + Capstone / Native Browser

```text
- dex parser + string/class/method index + invoke/const-string xref
- on-demand method smali generation; Dex Browser page
- module/address disasm + function candidate + asm search; Native Browser page
```

### v0.9 — Method Body Recovery + native constant scanning + direct syscall

```text
- L.7 passive recovery + controlled triggers (tiered, not full invoke)
- H.4 stripped native crypto constant-signature scan; H.5 string-decryption routine observation
- E.9 direct syscall L1 detection + L2 DBI observation
```

### v1.0 — QBDI Trace + MCP + complete workbench

```text
- QBDI function/address-range trace (filtering/throttling/sampling); Trace Viewer
- MCP Streamable HTTP + full tool schema + shared Service Layer with HTTP + auth token
- full sandbox coverage + device tests all green; permission control + session recording/replay; data export
```

### v1.1+ — Non-standard runtime identification (U)

```text
- Flutter / Unity(il2cpp) / RN(Hermes) identification and observation entry (not in MVP)
```

---

## 8. Version dependencies

```mermaid
flowchart TD
    V01[v0.1 skeleton+simulated injection] --> V02[v0.2 Dump]
    V02 --> V03[v0.3 ART structure-level capture]
    V01 --> V04[v0.4 Java Hook+Crypto]
    V03 --> V05[v0.5 anti-interference S+anti-analysis V]
    V04 --> V05
    V04 --> V06[v0.6 Object Inspector T]
    V04 --> V07[v0.7 network+correlation]
    V03 --> V08[v0.8 Dex index+Capstone]
    V08 --> V09[v0.9 recovery+constants+syscall]
    V05 --> V10[v1.0 QBDI+MCP+workbench]
    V06 --> V10
    V07 --> V10
    V09 --> V10
    V10 --> V11[v1.1+ non-standard runtime U]
```

**MVP forensic loop (≈ v0.3 + v0.4 + v0.5 subset + v0.7 subset)**:

```text
simulated injection → ART structure-level dump of real runtime dex (against obfuscation/hardening)
        → plaintext-boundary hook obtains key/iv/plaintext (against encryption)
        → anti-interference diagnosis confirms capture is uninterrupted under AntiDebugMock (against anti-debugging)
        → network↔crypto correlation maps ciphertext to plaintext and caller
        → audit logs throughout; reproducible and maintainable
```

---

## 9. Technical boundaries (must be stated clearly in product copy)

### What can be done reliably

- maps enumeration, dex/so/memory dump
- Java API hook, crypto API observation
- file read/write observation (with source annotation)
- address-range native trace (`native_hook` + `trace_digest`; QBDI instruction-level trace is an **optional backend**; if it cannot start, treat as `SKIP:optional-dependency`)
- Capstone disassembly, MCP control (Web UI is frozen as a read-only viewer)

### Cannot promise 100%

- unpacking every shell
- hooking every native function (**this is deliberately not done**: full direct syscall interception is decided not to be done, and statically linked/inlined wrappers are not promised either; see §9.1)
- whole-process instruction trace without performance impact
- all stripped so function boundaries are accurate
- VMP shell Java recovery
- identical ART structures across all Android versions

**Recommended product description**:

```text
General-purpose Android runtime reverse-analysis tool: runtime observation, on-demand trace,
dex/so/memory dump, ART structure-level unpacking assistance, live object introspection,
plaintext-boundary crypto observation, anti-analysis behavior observation, Java/native analysis workflows;
Zygisk injection (official path).
```

### 9.1 Feasibility analysis of high-risk capabilities

For each high-risk capability, give mechanism / feasibility / risk / verification point / fallback:

| Capability | Mechanism | Feasibility | Main risk | Verification point | Fallback |
|---|---|---|---|---|---|
| Plaintext-boundary crypto hook | native EVP/SSL inline hook + JCE provider observation | **High** | symbols missing with native static linking+strip | NativeCrypto asserts key/iv/plaintext | target via H.4 constant scanning |
| Network↔crypto correlation | same thread + time window + correlation_id | **High** | cross-thread asynchronous encryption before sending | ObfuscatedFlow end-to-end pairing | loosen to process-level weak correlation + human confirmation |
| ART structure-level dex dump | ClassLinker/DexCache/DexFile get begin/size | **Medium-high** | ART structures change across versions, CompactDex | PackerMock compares hashes across multiple API levels | fall back to magic scan + header repair |
| Anti-interference survival (S) | early-inject, minimal footprint, hook self-check countermeasures | **Medium** | cannot guarantee against all commercial hardening | AntiDebugMock covers ptrace/maps/prologue checks | diagnosis layer first reports "cannot defeat", switch to minimal intrusion |
| Live object introspection (T) | JNI + ART heap traversal, enumeration + field reading | **Medium-high** | full-scan performance on large heaps, GC consistency | HeapObjectActivity asserts field values | limit class + count/depth caps |
| Anti-analysis observation (V) | hook the target's ptrace/su/signature/property checkpoints | **Medium-high** | direct syscall detections missed | DetectionActivity asserts detection-list hits | combine with E.9 syscall hotspot detection |
| direct syscall coverage (E.9) | svc scanning + libc hook attribution | **Medium** (observation) | interception is high-risk and crash-prone | sandbox direct-syscall mock | **Full interception (seccomp/PTRACE_SYSEMU) is decided not to be done (2026-10-01)**: ptrace/seccomp are themselves strong fingerprints and conflict with low detectability; existing svc-site hook + libc hook already cover attributable paths |
| Controlled method trigger (L.7) | single-method reflection/ArtMethod invoke | **Medium** | triggers business side effects/self-destruct | only enabled in sandbox | dry-run + skip dangerous methods by default |
| QBDI instruction trace | QBDI range DBI (**optional backend**) | **Medium** (depends on ROM; `qbdi_addCodeCB` returns 0 on this machine) | conflicts with JIT/hardening, performance | when it cannot start, report `SKIP:optional-dependency` + real error code | mandatory filtering + throttling; no whole-process |

**Conclusion**: the main weapons (plaintext-boundary observation + network correlation) have **high** feasibility and are the foundation; ART extraction and live introspection are **medium-high** and are the differentiated core; anti-interference and direct syscall close out as "diagnosis first, resilience optional"—**full syscall interception is not done** (2026-10-01 decision), and we do not gamble on "defeating all hardening".

---

## 10. Risks and mitigation

| Risk | Mitigation |
|---|---|
| Target App OOM/ANR | heavy work all in adhd; Agent ring buffer throttling |
| Web exposed on LAN | localhost by default; LAN requires token + allowlist |
| Full trace freezes | mandatory filtering; instruction trace requires second confirmation |
| PLT hook misses | multi-backend abstraction; UI annotates source and limitations |
| VMP shells | auxiliary analysis and localization; no promise of Java recovery |
| Large data transfer | shm fd; dex/so written to disk, not passed in memory |

---

## 11. Test strategy

All acceptance checks prefer **sandbox simulated injection** (no root needed, deterministic, CI-runnable), then go to a physical device (Pixel 6 Pro / Android 16 / arm64).

| Version | Verification method (pass/fail signal) |
|---|---|
| v0.1 | under simulated injection the Agent connects to adhd; maps entry count matches `adb shell cat /proc/<pid>/maps`; Dashboard online |
| v0.2 | AntiDumpMock + DynamicDex; dump hash comparison |
| v0.3 | PackerMock (including InMemoryDex); dex hash dumped by ART structure matches the known sample |
| v0.4 | JavaCryptoActivity all algorithms; automatic assertion of key/iv/plaintext at the plaintext boundary |
| v0.5 | capture is uninterrupted under AntiDebugMock; DetectionActivity asserts detection-list hits |
| v0.6 | HeapObjectActivity asserts live object field values |
| v0.7 | ObfuscatedFlow end-to-end: assert ciphertext↔plaintext↔caller pairing |
| v0.8 | known dex xref comparison + known so symbol/disasm comparison |
| v0.9 | NativeCryptoStripped constant scan hits + inline hook gets the key |
| v1.0 | TraceActivity call tree replay; device test suite all green |

---

## 12. Milestone schedule (reference, one full-time person)

| Version | Contents | Target week |
|---|---|---|
| v0.1 | skeleton + simulated injection + self-audit | W2 |
| v0.2 | Dump Engine | W5 |
| v0.3 | ART structure-level Dex capture | W8 |
| v0.4 | Java Hook + Crypto plaintext boundary | W11 |
| v0.5 | anti-interference (S) + anti-analysis observation (V) | W14 |
| **MVP** | v0.3 + v0.4 + v0.5 subset + v0.7 subset forensic loop | W16 |
| v0.6 | Object Inspector (T) | W17 |
| v0.7 | network + correlation | W19 |
| v0.8 | Dex index + Capstone | W22 |
| v0.9 | recovery + constant scanning + syscall | W24 |
| v1.0 | QBDI + MCP + complete workbench | W28 |
| v1.1+ | non-standard runtime identification (U) | — |

---

## 13. Next actions (v0.1)

> Update `PROGRESS.md` and `git commit` after each completed step. Working method: Explore → Plan → Implement → Verify.

1. **Initialize monorepo**: `agent/`, `injector/`, `daemon/`, `web/`, `proto/`, `sandbox-app/`, `tests/`
2. **proto v0**: `Ping`, `ProcessInfo`, `MapsRegion`, `Event` skeleton
3. **Minimal runnable adhd**: HTTP `/health` + WebSocket + Agent registration
4. **libadh_agent bootstrap**: **dual entry**, connect to adhd, report pid/package, maps enumeration
5. **sandbox-app + simulated injection**: dlopen loads the agent, establishing a verifiable loop (v0.1 acceptance signal)
6. **Web Dashboard shell**: show the list of connected Agents
7. **Finalize the build toolchain** (NDK/CMake; adhd language) and fill in the build/verify commands in `CLAUDE.md`
8. **docs/threat-model.md draft**: Web access control requirements

---

## 14. Restating the principles

```text
On-demand decompilation is responsible for "understanding the code";
trace is responsible for "seeing real execution";
dump is responsible for "getting real runtime content";
unpacking assistance is responsible for "turning hidden code into an indexable dex".
```

```text
libadh_agent.so  — capture and execution, the lighter the better
adhd             — analysis and services, the stronger the better
Web UI           — observation and interaction, visible in real time
```

This is the essential difference between **ADH (Android DecryptHub)** and a demo / on-phone jadx.
