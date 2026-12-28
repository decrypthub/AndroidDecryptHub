# ADH v3.3.0 — QuickJS-ng controlled script escape hatch, multi-hop pointer chains and batch primitives, focused MCP view, and automatic control version

> Release date: 2026-12-23 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.3.0** (`versionCode 50`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.6.0**

## New capabilities and fixes in this release

### I. Controlled lightweight in-process QuickJS-ng script escape hatch (`script_eval`)

1. **Add free-form script expressiveness while preserving Zygisk `memfd` stealth and zero resident threads**:
   - Agent adds an optional embedded `quickjs-ng v0.10.1` (MIT, pure C11 core engine only, no libc/os/filesystem modules; `tools/fetch_quickjs.sh` pulls it automatically; exported symbols strictly keep the 7 bootstrap entry points unchanged).
   - Each `script_eval` call creates and immediately destroys an independent `JSRuntime`/`JSContext`, enforcing four limits: memory `1..32 MiB` (default `8 MiB`), stack `512 KiB`, wall-clock interrupt timeout `50..10000 ms` (default `2000 ms`), and output `<= 48 KiB`.
   - Exposes the controlled global object `adh`: `adh.mem.{readHex, readUtf8, readU32, readU64, readPtr, region, writeHex}`, `adh.mod.{base, findExport}`, `adh.ptr.{add, sub, untag}`, `adh.java.{classExists, getStaticField}`, `adh.args`, and `adh.emit`/`console.log`. Memory writes are disabled by default and require the Host to explicitly pass both `allowWrite:true` and `confirm:true`.

### II. High-frequency exploration combination primitives and error self-healing

2. **`memory_read_chain` (read-only)**: supports absolute addresses or ASLR-safe `module+0xoffset` automatic base resolution + up to 8 hops of ARM64 pointer-chain dereference (strips TBI/MTE high tags by default) + automatic decoding of `hex`, `asciiPreview`, `u32`/`u64`, and `cString`; on NULL or unreadable memory it clearly returns the completed `hops` and `stoppedAtHop`.
3. **`batch_ops`**: executes 1..16 steps of ADH tools sequentially in a single round trip; read-only batches automatically waive the write-lock CAS, while batches containing write/analysis steps strictly pass the P1 gate; recursive nesting is forbidden.
4. **Unknown tool name self-healing**: when `handleMcp` encounters an unknown tool name, it returns the closest real tool name list in both the `-32602` error message and `data.similarTools`.

### III. Zero-friction CLI / MCP (`adh 0.6.0`)

5. **Focused core tool view (`adh mcp --focused` / `ADH_MCP_PROFILE=focused`)**: condenses 100 flat tools into 28 curated core tools (automatically compresses overly long descriptions) + local `adh_find_tools` for on-demand search of all tools, while all 100 Host tools remain directly callable; `adh doctor --mcp-config --focused` generates the corresponding client config in one step.
6. **Single-Agent safe automatic control version (enabled by default; disable with `--no-auto-control`)**: when a write tool is called without an explicit `_operation` and returns `CONTROL_REQUIRED`, the proxy automatically observes `operations(snapshot)` once and submits once with the version filled in only if not taken over/paused/isolated by the operator; an explicitly passed expired `_operation` (`STALE_CONTROL`) or operator-held lock (`CONTROL_HELD`) still strictly fails closed.

### IV. Edge-case bug fixes

7. **Agent `mem.c`**: `build_maps_json_paged` adds `adh_untag(target_addr)` (fixing 0 hits when looking up maps by address for ARM64 TBI pointers) and `snprintf` buffer-overflow protection (`rec[1024]`).
8. **Device Daemon `DeviceOperations.kt`**: fixes the deadlock where the ledger has `>= 512` unresolved `unknown` records plus other terminal records reaching the 1024 limit, and hard-reserving 512 terminal records causes `operations.resolve` to trigger `LEDGER_FULL`.
9. **Gate alignment**: updates `tools/verify_v26_footprint.sh` to match the current 7-symbol allowlist in `exports.map`.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.3.0.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.3.0-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.6.0`), or run `pip install -U android-decrypt-hub`.
