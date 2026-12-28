# ADH (Android DecryptHub) — As-Built Architecture

> This document describes the architecture **actually implemented by the current code** (rewritten from source on 2026-11-29; re-checked against source for v3.6.0 on 2026-12-27).
> Specification: `REQUIREMENTS.md`; progress: `PROGRESS.md`; current Device runtime contract: the three-party source and capability catalogue (`DeviceOperations.capabilities()`); the M1 `capability-platform/CONTRACT.md` is a historical freeze.
> Since 2026-11-28 the architecture is current-only: Agent TCP/POP, `ADH_LEGACY_DEVICE_COMPAT`, and the standalone browser workbench have been removed;
> there is no Host-side Agent TCP listener and no `adb reverse` business channel (ADB is only a USB bootstrap/install/forward adapter).

> 2026-11-30 user decision: once the phone's LAN switch is on, the computer connects directly by IP + port; no pairing code, computer approval, or ADB. Binder24 is updated as a pair; TLS provides encryption rather than first-contact trust; write protection and unknown-no-replay remain.
> Navigation: [Documentation library](INDEX.md) · [Connections and pure-LAN direct connect](implementation/CONNECTIONS.md) · [State/control chain](implementation/STATE_AND_OPERATIONS.md). After changing the architecture, update this page, the matching MAP, and the implementation index.

## Layers (red line honored)

```
Target app process            libadh_agent.so     collect / execute only
  (device, arm64)             │  listens on abstract UDS (no TCP, no outbound connect)
                              │  adh.runtime.<pid>.<ticks>  — control channel
                              │  adh.bulk.<pid>.<ticks>     — bulk/event channel
Device Daemon (phone, root)   device/:daemon      authenticates peer, owns Agent routing/bulk proxy,
                              │                   files, runtime diagnostics, rootWatch, hook-plan cache
                              ▼
Host ADH Daemon (PC)          daemon/ (adhd)      analysis · storage · HTTP · WS · MCP · orchestration
                              │  Device RPC over USB / explicit open LAN (TLS, phone opt-in)
AI / MCP client / adh CLI      machine clients    observe · search · drive
```

- **Agent** (`agent/`, C/C++ NDK): loaded via `System.loadLibrary` (simulated injection) or the Zygisk injector.
  Dual entry `JNI_OnLoad` / `adh_agent_start`. The first loaded copy owns bootstrap; later copies stay inert.
  **Listens** on two abstract Unix-domain sockets (kernel-authenticated root broker peers only);
  it never dials out. Device Daemon connects in; Host orchestration reaches it through the
  authenticated Device channel. Executes bounded commands, streams results. No HTTP/DB/TCP.
- **Device Daemon** (`device/:daemon`, root `app_process` APK on phone): scope/module-state/process-control
  Binder for Manager + Device RPC surface for Host: agent routing (`agent.routes/request/events`),
  AgentControl, AgentBulk (`agent.bulk.events/read`), scoped files (`files.list/read/writeText`),
  runtime diagnostics (`/proc` inspection, Mode-0 out-of-process maps/memory reads, explicit
  `cgroup.freeze` thaw), fixed SHA-pinned rootWatch collector (eBPF V2 / perf), early/hook-plan cache.
  Not an analysis service.
- **Host ADH Daemon** (`daemon/`, npm `adhd`, Node 24 + TypeScript, no build step):
  runtime gateway/discovery/commands/event pipeline, device bridge (USB + opt-in direct LAN TLS),
  agent registry, capture store (RAM + SQLite + JSONL), dex parser/indexer, ELF analysis,
  dump storage, REST+WS on `8088` (**binds `0.0.0.0`**; operator writes gated by `x-adh-operator-key`),
  MCP server (POST-only JSON-RPC, 100 tools). There is no browser console; package-pinned MCP remains at `http://<host>:8088/<package>/mcp`.
- **Browser panel**: removed on 2026-12-08. Host no longer serves `/` or `/index.html` as a workbench;
  clients use MCP, the `adh` CLI, or explicit HTTP APIs. There is no panel-only write shortcut.
- **Injector** (`injector/zygisk/`): Magisk/KernelSU module zip; starts Device Daemon at boot,
  packages its APK + the SHA-pinned rootWatch collector; companion runs in pre/post-specialize,
  memfd-stealth loads the agent (`memfd:jit-cache`), enforces hard excludes and allowlist scope.
- **Shared** (`shared/`): pure view contracts (`capture_boards.ts`, `capture_snapshot.ts`,
  `crypto_view.ts`, package `@adh/shared`) consumed by Host and machine-facing projections.
- **CLI**: `adh` (`daemon/src/cli.ts`, `npm run adh`) is the single implementation of the adhd client and target-agent resolution.
  AI/MCP access uses the **published** `adh` CLI (PyPI `android-decrypt-hub`, in-repo `cli/` directory):
  `adh connect <host:8088>` then `adh mcp` (stdio). The CLI also exposes 9 shared PC-side `vmp_*` tools
  (static VMP analysis/disassembly, Unicorn ARM64 emulation, trace folding, Oracle verification) with an
  offline fallback when Host port `8088` is unreachable. AI clients do not configure the HTTP `/mcp` endpoint directly.

Do **not** confuse **Host ADH Daemon** (`daemon/` on PC) with **Device Daemon** (`device/:daemon` on phone).

## Wire protocol (current)

The frame format is inherited from the legacy protocol: `u32 len BE` + `u8 type` + payload; `FRAME_JSON (0x01)` carries one JSON object.
The rest of the transport layer has changed completely:

- **Control channel** (`adh.runtime/1`): the Device side connects in to the agent's UDS. First frame agent→peer
  `{"t":"runtimeHello","protocol":"adh.runtime/1",...,"legacyTcp":false,"controller":...,"bulk":{...}}`.
  Commands `cmd {id, op, ...}` / results `cmdResult` use request-response. Bounded: inbound max 64 KiB, outbound max 768 KiB.
- **Bulk channel** (`adh.bulk/1`): separate UDS, first frame `bulkHello`, sources `events/memory/file/trace`,
  max request 64 KiB / response 96 KiB / chunk 64 KiB, paging (capacity 128, maxPage 8).
- **Identity**: process-generation identity (`pid`, `uid`, `starttimeTicks`, `agentInstanceId`) —
  there is no Host-assigned sessionId; stale generations are rejected.
- **Local-channel narrowing (D06)**: heavy inspection ops (`got_enum`/`search`/`scan_magic`/`art_dexfiles`) are rejected directly on the
  local UDS with `UNSUPPORTED_OPERATION`; complex ELF/JNI/full-memory inspection is a Host-side function over the authenticated Device path.
- There are no `ack`/`pong`/push-style `maps` message frames; `ping`/`maps` exist as bounded read ops.

## Agent commands (collect/execute)

The authoritative list is the dispatch table in `agent/src/bootstrap/agent_cmds.c` (`ADH_AGENT_OPS`, 43 ops):

`maps · read · write · search · scan_magic · mem_backend · list_dir · read_file · art_dexfiles ·
ping · frame_echo · compat_probe · file_probe · load_so · trigger · capture_start · capture_stop ·
capture_policy · capture_methods · java_capture · java_hook · java_enum · java_call · java_call_result ·
javahook_probe · jni_hook · jni_onload · jni_env_hook · native_hook · native_call · got_enum ·
gothook_selftest · stealth · module_watch · hw_watch · object_inspect · object_set · object_invoke ·
qbdi_trace · qbdi_read · bulk_prepare · bulk_release · script_eval`

Capture reality: **crypto capture is Java-only** (JCA registry: Cipher/Mac/MessageDigest/Signature, with a streaming evidence chain);
native crypto capture (including the whole EVP family) is retired — native `EVP_AEAD_*` was removed on 2026-11-27 by user decision.
TLS plaintext capture (`SSL_write`/`SSL_read`, bounded copy, filtering HTTP/2 control frames) and file read/write capture
(`open/openat/read/write` plus syscall/chk variants, resolving the real path via `/proc/self/fd`) remain built in.
Everything else is an explicit hook: `native_hook` (got/inline/sites/vtable), `java_hook`/`java_capture`
(optional LSPlant backend), `jni_env_hook`.

Core primitives: `got_replace()` (GOT/PLT engine), Dobby inline backend (optional build), `resolve_sym()`,
`load_app_class()`, bounded capture/trace buffers, tagged-pointer untagging, QBDI hit-point trace
(per-thread VM, bounded to 300 ms / 65536 instructions) + software write watchpoint, `hw_watch` (`perf_event_open`),
stealth memfd executable memory pool (`memfd:jit-cache`). The kernel-side `root_watch` collector runs in a separate
root process (perf hardware watchpoints / eBPF uprobe V2, zero `ptrace`), not inside the target.

## adhd analysis (heavy work)

- **Dump engine**: maps, memory read/search/scan_magic, region dump + sha256 dedup,
  SO reconstruction, ART dex capture; compact dex is stored as-is (not expanded).
- **Dex**: full parse (string/type/method/class/code_item), SQLite index (string/class/method/field
  + invoke/string/field xref + reflection index), static crypto scan. **No pseudo-Java output**;
  smali relies on the external SDK `dexdump -d`.
- **Native**: Capstone 5 WASM disassembly (**ARM64 only**), llvm-readelf/objdump imports/exports/strings,
  crypto constant scan, direct-svc scan and attribution, ELF xref (`adrp+add`/`ldr` forms).
- **Trace & VMP analysis**: persisted QBDI traces (`trace_store.ts`, `trace_session`) and offline VMP analysis
  (`vmp_trace_analyzer.ts`: taint slicing, trace diff, dispatcher/handler folding, lookup-table hotspots);
  the CLI additionally ships the shared `vmp_core/` static/emulation/Oracle workbench.
- **Correlation**: crypto ↔ net joins on thread + time window (`flow.ts`; a co-occurrence clue, not a content-hash proof).
- **Events**: 4 capture categories (`crypto`/`net`/`file`/`system`); detection is derived analysis, not an event type.
  Storage: RAM ring + SQLite (`capture-history.sqlite`) + per-packet JSONL rolling archive.
- **Root watch / Mode-0**: `root_watch` supports perf and eBPF uprobe V2 backends (kernel-side filtering, bounded
  binary/text output frames); Device runtime diagnostics provide out-of-process `/proc` maps and memory reads and
  explicit cgroup thaw independent of Agent injection.

## Verified capability map (module → verify script)

The `tools/verify_all.sh` registry is authoritative (139 entries = 43 host + 96 device; counted 2026-12-27).
See `docs/FEATURE_STATUS.md` §1 for the per-capability mapping. `verify_v30_fridagadget` and `verify_v34_ecapture`
are intentionally archive-only and not registered; `verify_v131_root_watch_mem.sh` is currently not registered.

## Build & verify

```
tools/build_agent.sh [--deploy]   # NDK cmake -> libadh_agent.so (fails loudly)
tools/build_detect.sh             # sandbox native mock lib
tools/verify_all.sh               # full regression; device checks auto-skip if offline
node tools/verify_pick.mjs        # pick affected checks from git status (prefer this)
```

Device: rooted flashable test phone (PGP110 / API 35 arm64 primary; ART resolver validated primarily on SDK 35, secondarily on 36).
