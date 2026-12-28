# ADH v3.2.3 — Fast `.dynsym` resolution, `memory_search` context preview, read-only probes that do not advance version, `tls:true`, and `java_hook` zero-hit diagnostics

> Release date: 2026-12-20 | Phone module / Manager / Device Daemon / Agent / Host unified version: **3.2.3** (`versionCode 45`, Binder24, `adh.device/1` `lan-open`) | Matching CLI: `android-decrypt-hub` **0.5.2**

## Additions and fixes in this release

1. **`java_hook` 0-hit diagnostic fields (Agent + Bridge DEX)**:
   - `AdhJavaHookBridge` adds `firstHitMs` to record the first-hit timestamp; `java_hook(action="status")` now outputs `classLoader`, `installedAtMs`, `firstHitMs`, and `verdict` (`"fired"` | `"installed-never-fired"`) for each hook, fully aligned with the `native_hook` diagnostic definitions.
2. **Fast ELF64 dynamic symbol reading `readDynSymbolsLive` (50MB-class large `.so`: 90s+ → ~3s)**:
   - `native_symbols` and `capture_start(tls=true)` preflight now precisely read only the ELF header, Program Header, `PT_DYNAMIC`, Hash table, and `.dynsym`/`.dynstr`, returning the complete dynamic symbol table without dumping the entire `PT_LOAD` image of the whole library.
   - `native_symbols` adds `strippedLikely: boolean` and suggestion hints for stripped/hidden modules to use `native_analyze` / `native_xref` / `memory_search`.
3. **`capture_start(tls=true)` and SSL export preflight**:
   - Supports `tls: true` enabling only `SSL_write` / `SSL_read` through `capture_policy(families="d=0,h=0,s=0,a=0,t=1,e=0,y=0")`; if the target `cryptoModule` does not export SSL symbols, it states directly `SSL_write/SSL_read not exported in <module> (likely statically linked or stripped)`.
   - For `tls: true` and `nativeCryptoRetired`, `captureInstallVerdict` no longer counts the 15 retired `-1` legacy native crypto counters in `attempted`.
4. **`memory_search` context preview & read-only probes do not increment `revision`**:
   - `memory_search` adds optional `contextBytes` (1..512), returning in one call the `contextAddr`, `contextOffset`, `contextHex`, and printable `preview` of the window around the hit.
   - `memory_search`, `memory_scan_magic`, `got_enum`, `java_enum`, `art_dexfiles`, `object_inspect`, `file_probe`, `detect_modules`, `trace_digest`, and `jni_field_digest` are marked `readonlyProbe`, retaining all P1 fencing without incrementing Host `revision`, so consecutive probes can reuse the same `_operation` without triggering `STALE_CONTROL`.
5. **`process_list` lists only active sessions by default & unified UTF-8 encoding**:
   - `process_list` returns only `online: true` sessions by default; pass `includeHistory: true` to view all offline history.
   - MCP HTTP responses add `charset=utf-8`, and `capture_controls` error messages are unified in clear English; matching `adh-cli 0.5.2` hardens the Windows UTF-8 fallback and adds `adh host stop --force` and `adh host start --reconnect <serial>`.

## Upgrade notes

- **Phone**: update online via OTA in KernelSU / SukiSU / Magisk, or flash `adh-bundle-v3.2.3.zip` and reboot.
- **Desktop**: download the matching `adh-host-v3.2.3-{windows-x64,darwin-arm64,linux-x64}.zip` (built-in `adh 0.5.2`), or run `pip install -U android-decrypt-hub`.
